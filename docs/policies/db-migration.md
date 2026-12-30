# Current datadir format policy
`bitcoin-rs` supports exactly one persistent datadir format for authoritative chainstate bytes. It does not migrate, translate, or silently recover incompatible state. A schema change increments `CURRENT_SCHEMA`. Use a separately named datadir for fresh replay or, for supported epochs, offline conversion with `tools/storage-convert`.
## CURRENT_SCHEMA scope
`CURRENT_SCHEMA` covers only authoritative chainstate bytes: the durable head, the coin set, body and undo extents and references, and identity metadata. Owner-local state (fee estimator, peer discovery, mempool snapshots, index layouts) carries its own versions and never moves this marker. The current epoch is `9`. On an empty datadir, the node writes and syncs the marker before it opens any authoritative store. It syncs the contents on all platforms and the directory where the platform permits it. The offline converter writes the target marker last. The node never deletes authoritative operator data automatically. A rebuildable derived-index namespace is the sole exception: worker startup can recreate that namespace under `IDX-05`. Network/backend datadir ownership and multi-process locking are configuration and lifecycle concerns outside this marker (tracked in issue #242).
| Datadir state | Startup action |
| --- | --- |
| Empty directory | Create and sync the current epoch, then initialize the current schema |
| Marker matches current epoch | Continue startup (no durable head yet starts cold) |
| Missing marker (implicit epoch `0`), malformed marker, other epoch, or head referencing missing/corrupt bytes | Refuse open with `incompatible_schema`; never open, convert, reset, or repair in place |

`rebuild-index` and `snapshot-export` require the same exact marker as startup: ASCII `9` followed by one LF. They reject `09` with LF, a missing LF, and CRLF before opening a backend. Neither command creates or repairs the marker. Conversion from historical epochs uses its separate reader.
## Rule profile marker
`RULE_PROFILE` is an owner-local file in the datadir root. `initialize_data_dir` in `crates/chain/src/events.rs` owns it. It is not authoritative chainstate bytes, so it does not move `CURRENT_SCHEMA`. It records the consensus rule profile that validated the stored history. Only regtest accepts the `bip360-p2mr-v0.13.0-pqsig` profile. On each other network, startup refuses the profile before it opens the datadir. The node needs this record because a startup replay of blocks that the datadir already committed (`LocalReplay`) does not run scripts again. A cold replay (`ColdReplay`) runs scripts, but only under the configured profile.
| Datadir state | Startup action |
| --- | --- |
| No `RULE_PROFILE` file | The datadir has the default `bitcoin` profile. Each datadir from before this marker has this state. |
| Empty datadir and the `bip360-p2mr-v0.13.0-pqsig` profile | Write `CURRENT_SCHEMA`, then write `RULE_PROFILE` as the bytes `bip360-p2mr-v0.13.0-pqsig` and one newline (temp file, fsync, rename, directory fsync), before any store opens |
| Recorded profile equals the configured profile | Continue startup |
| Recorded profile differs from the configured profile, in either direction | Refuse open with `RuleProfileMismatch`, which names both profiles |
| Other bytes | Refuse open with `RuleProfileUnrecognized` |

Startup refuses open with `RuleProfileUnrecognized` for the old markers `bip360-p2mr` and `bip360-p2mr-pqsig` under both the `bitcoin` and `bip360-p2mr-v0.13.0-pqsig` profiles. The earlier rules could accept a depth-zero spend without executing the leaf. BIP360 version 0.13.0 requires script validation at every depth. Keep the old datadir unchanged. Use a new, empty regtest datadir. Do not copy a new marker into an old datadir.

The node never adds, removes, or rewrites the file in an existing datadir, and it does not migrate or reset data for a profile change. Use a separate datadir for each profile. If the node stops after it writes `CURRENT_SCHEMA` and before it writes `RULE_PROFILE`, the next start with the experiment profile refuses that datadir; use a new datadir. The node cannot detect a removed file: a removed file reads as the default `bitcoin` profile, so the datadir then opens under the default rules with no error. The operator MUST NOT remove, rename, or edit the file. `tools/storage-convert` copies the file byte-for-byte.

## Removing AssumeUTXO without a schema change

The removed `--assumeutxo-manifest` flag and `assumeutxo_manifest` TOML key are rejected. `BITCOIN_RS_ASSUMEUTXO_MANIFEST` is no longer read; a fresh node configured only by that variable uses normal initial block download.

The removal itself changed no schema epoch, and the durable-head v4 frame remains current. An ordinary datadir needs no conversion for the removal. The later changes to block, undo, and coin records require the conversions specified below. The former 243-byte status area is reserved and ordinary heads write it as zeroes. Startup refuses unfinished or failed activation and any in-flight activation marker, even without a durable head.

A previously finalized datadir can retire the old status on startup only if its published ordinary checkpoint opens with an actual verified engine image, matches the durable tip and known anchor ancestry, and the durable script attestation satisfies the selected validation mode. Otherwise, use the previous release to finish validation and publish a complete checkpoint at the durable tip, restore a backup, or resync in a separate directory. Retirement zeroes only the old status and preserves the canonical head and attestation. The offline converter has no schema step for the removal.

## Operator resync procedure
1. Stop the node on the old datadir. Keep the old datadir untouched; incompatible code never opens it.
2. Create a separately named datadir for the new schema epoch.
3. Replay the chain from the network (or an explicit archive/reindex input) with the new binary.
4. Verify identity before use: pinned stop identity (height, block hash), durable head hash, and recorded body/undo digests.
5. Body, undo, and metadata bytes and their directories are fsynced before the durable head commits.
6. Switch the manifest to the new store atomically; the switch touches the new store only.
The durable head is the only commit point. Body and undo frames are appended and synced. Then one atomic named-family batch commits the head, undo rows, coin replacements, and metadata. Coins live in the engine `coins` keyspace (`ColumnFamily::Coins`) and are part of that batch. No journal and no periodic coin export carries them. Crash residue is ignored: file length and valid frames never promote a head. An unresolved batch resolves to the prior or the wholly proposed root, never a mix.

## Offline conversion

Stop all node processes before conversion. Keep the source offline and give the converter exclusive access to each target. All roots, including optional pool roots, MUST be distinct. No root can contain another. Each target MUST be empty or absent with an existing parent. The storage engines use filesystem paths in background threads. Prevent other processes from changing either tree or replacing any path component during conversion.

```text
bitcoin-rs-storage-convert --from <old-datadir> --to <new-datadir> [--to-engine rocksdb|surrealkv|mdbx] [--pool-from <old-pool-datadir> --pool-to <new-pool-datadir>]
```

| Source epoch | Target epoch | Conversion |
| --- | --- | --- |
| `2` | `3` | Copy checkpoint roots, `assumeutxo/`, `chainstate-journal/`, and `blocks/` byte-for-byte. |
| `3` | `9` | Build coin rows from the verified checkpoint and replay the suffix. Rewrite historical generations and publish a converted checkpoint. |
| `4` through `6` | `9` | Rewrite coin, undo, and block records, including the affected rows in checkpoint images. |
| `7` | `9` | Rewrite coin and undo records. Copy `blocks/` byte-for-byte. |
| `8` | `9` | Rewrite coin records. Copy block files and undo rows byte-for-byte. |
| `9` | `9` | Change the storage engine without changing the coin, block, or undo format. |

For epoch 2, use two distinct empty targets. Run `--from <epoch-2> --to <epoch-3>` first. Inspect the verification report before you run `--from <epoch-3> --to <epoch-9>`. Do not start the current node on the intermediate epoch 3 datadir.

The converter MUST leave the source unchanged. It opens each persistent source engine only on a scratch copy under the target's `.convert-src/` directory. It loads memory checkpoint images into RAM. It copies rows in ascending key order through `write_durable`. Ordinary batches target 64 MiB. A larger row stays in one batch.

For each unchanged family, the source and destination row counts and SHA-256 digests MUST match. Each row contributes `len(key) || key || len(value) || value` to the digest, with each length encoded as a little-endian `u32`. For changed families, the report covers the destination bytes. The converter recodes `UndoData` from version 1 for epochs 3 through 5 and from version 2 for epochs 6 and 7. The target row count MUST equal the source row count. The destination digest covers the version 3 bytes.

No conversion to epoch 9 copies the retired `assumeutxo/` archive or `chainstate-journal/`. The converter copies `peers.dat`, network-scoped `peers-<magic>.dat` address books, `mempool-snapshot.dat`, `fee-estimator-history.dat`, and `RULE_PROFILE` byte-for-byte. It skips `.lock`, `process-epoch*`, `.CURRENT_SCHEMA.tmp`, and unknown files.

After verification, the converter removes scratch files and publishes `<to>/CURRENT_SCHEMA` last (`3\n` or `9\n`). It syncs the temporary file, renames it, and syncs the directory. Inspect the JSON report for the source and target epochs, namespaces, row counts, digests, and file sizes before you switch datadirs. A report write or flush failure MUST return a failed exit status. The target marker can already exist in this case. Inspect the target rather than assuming rollback. If conversion fails, keep the source unchanged and use a separate, empty datadir for a retry or fresh replay.

## Epoch 8 to 9 conversion

The node refuses an epoch 8 datadir. Do not edit `CURRENT_SCHEMA` to bypass this check. Use [offline conversion](#offline-conversion) or [fresh replay](#operator-resync-procedure) in a separate datadir.

In epochs 4 through 8, each `coins` value repeats the 32-byte little-endian txid from its key. In epoch 9, only the key stores the txid. The value starts with the four-byte little-endian output count. The framing byte moves from offset 36 to offset 4. Each value is 32 bytes shorter. The outputs do not change.

For every source from epoch 4 through 8, the converter MUST apply these checks to the live `chainstate` and each ordinary and historical checkpoint image:

1. Validate each `coins` key as an exact 32-byte `CoinKey`.
2. Require the first 32 bytes of the old value to match the key byte-for-byte.
3. Decode the remaining bytes as a `UtxoRecord` with that key. Write those bytes unchanged under the same key.
4. Compare the row count and SHA-256 digest of the converted source rows with a scan of the target `coins` family. Use the new value length and the bytes without the txid prefix in both digests.

A malformed key, missing or mismatched prefix, invalid record, or failed comparison MUST stop conversion before publication of `CURRENT_SCHEMA`. The converter MUST NOT infer a format from individual rows. Epoch 3 builds new records from its checkpoint. An epoch 9 engine copy already has the new format and MUST NOT remove another prefix.

## Epoch 6 to 7 conversion

Epoch 7 is retired. This historical conversion introduced chunked block records. Conversions from epochs 3 through 6 to epoch 9 apply this block rewrite without publishing an intermediate datadir.

Epoch 7 changes the block file record. An epoch 6 record is a 44-byte header (`BRSB`, body length, height, hash) and the raw body. An epoch 7 record is a 48-byte header (`BRSZ`, body length, height, hash, stored length), a chunk table, and the chunks. Each chunk holds 64 KiB of the body. A chunk is one zstd frame. A chunk is raw if it is shorter than 1 KiB or if zstd does not make it smaller. A body position keeps its file number and its body length. Its offset changes.

The `6 -> 7` step runs these actions in order:
1. It copies the `chainstate`, `txindex`, and `ledger` namespaces into the target engine with the per-family digest checks.
2. It reads each `blocks/blkNNNNN.dat` file with the retained `BRSB` reader and writes the records to the same file name in the target. It stops at the first incomplete or unframed record of a file. The report gives the source bytes after that point as `unframed_source_bytes`. It then reads each target record back. The SHA-256 of the target bodies MUST equal the SHA-256 of the source bodies. It copies other files in `blocks/` byte-for-byte.
3. It rewrites each block body position in `BlockBodies` and the body extent of the durable head in the target `chainstate`. A position that names no source record keeps its bytes, and the record header check refuses it at read time. A position can name a complete source record after the point where action 2 stopped. The epoch 6 reader loads that record, and the target does not hold it. Such a position stops the conversion before `CURRENT_SCHEMA` is written. The head extent MUST name a record boundary of a recoded block file. Any other head extent stops the conversion before `CURRENT_SCHEMA` is written. When the block rewrite serves an epoch 3 source, the unbound head extent refusal waits for replay so that replay can name the first missing body. The destination digests of `BlockBodies` and `UtxoMeta` cover the new bytes.
4. It converts each checkpoint generation image as specified below and applies the same rewrite to each image. An image head extent whose block file is absent from the source keeps its bytes, because pruning can remove that file after the image was taken. An image head extent inside a present file that is not a record boundary stops the conversion.

The report lists each recoded file under `recoded_block_files` with its record count, source bytes, target bytes, and body digest.

## Epoch 7 to 8 conversion

Epoch 8 is retired. The converter applies the undo rewrite described here to epoch 7 sources as part of the direct conversion to epoch 9.

Epoch 8 changes the undo record to format version 3. A version 2 record stores the outpoint (36 bytes), the 8-byte value, the script, the coinbase flag, and the 4-byte height of each spent coin. A version 3 record stores one bit for each non-coinbase input of its block. A coin that an input spends has a set bit and no outpoint, and these coins follow in input order. The decoder takes their outpoints from the inputs of the block. A restored coin that is not an input of the block is an extra. The extras list follows the coins, and each extra keeps its 36-byte outpoint. The explicit form has an input count of zero and stores each coin as an extra, so it needs no block. Each coin stores the value, the script, and the height in the compressed forms of the coin record.

The `7 -> 8` step runs these actions in order:
1. It copies the `chainstate`, `txindex`, and `ledger` namespaces into the target engine with the per-family digest checks. It recodes each `UndoData` row in `chainstate` and `txindex` from version 2 to the explicit form of version 3. It copies `ledger` unchanged. The explicit form keeps each outpoint and needs no block. The row count MUST equal the source row count.
2. It copies the chunked `blocks/` files and the other engine-independent files byte-for-byte.
3. For each `UndoData` row in the target `chainstate`, it reads the block body through the body position row. It reads the block files and changes none of them. If the body is present, it verifies the header hash against the undo key and checks the block transaction commitment. Then it decodes the row against the inputs of the block and writes the row again. The new row has no outpoint for a coin that an input of the block names. An extra coin keeps its outpoint. A row that does not match its block stops the conversion. A block record that is present but unreadable also stops the conversion. If the body position row or the block file is absent, the row keeps the explicit form. The destination `UndoData` digest covers the final bytes.
4. It converts each checkpoint generation image as specified below and applies actions 1 and 3 to the `UndoData` family of each image.

## Epoch 6 to 9 conversion

The converter applies the epoch 8 undo recode with the uncompressed source block records and the original body positions. It applies the historical epoch 7 block rewrite to the live files and rebinds body positions and head extents in the live chainstate and in each converted checkpoint image. It also converts the coin rows in the live chainstate and checkpoint images. It publishes only epoch 9.

## Epoch 5 to 9 conversion

The converter writes an epoch 9 datadir directly. It does not publish an intermediate datadir.

The `5 -> 9` route runs these actions in order:
1. The converter copies the `chainstate`, `txindex`, and `ledger` namespaces to the target engine. It checks the `coins` digest against the converted source rows. It checks unchanged families against the original rows. For each `UndoData` row, the converter reads the key hash, decodes the version 1 row, and writes the version 3 explicit form. The row count MUST equal the source row count.
   - The historical `5 -> 6` substep removes created outputs from the undo rows. The node derives these outputs from block bytes.
2. The converter copies the other engine-independent files, omitting the retired `assumeutxo/` snapshot archive. It compacts live `UndoData` against the uncompressed source blocks, then recodes `blocks/` and rebinds body positions and the head extent in the target `chainstate`. The destination `UndoData` digest covers the final bytes.
3. The converter converts each engine image under `chainstate-checkpoints/` and `assumeutxo-historical-checkpoints/`, including the coin conversion, version 3 undo recode, and block position rewrite. It recomputes engine commitments and manifest digests, then rebinds historical head references and `CURRENT` before snapshot finalization. It reads the converted durable head. If the head names no snapshot base (`Uninitialized`, or a `Failed` anchor the node refuses to open), the step performs no snapshot work.
4. When the head names a snapshot base, the step resolves the compiled trust anchor for that height and hash. An unrecognized base stops the conversion with a typed error.
5. When the copied checkpoints hold a checkpoint the snapshot base resumes from (base on the checkpoint ancestry, with the pinned coin hash and transaction count when the checkpoint sits at the base), the step keeps it and drops the archive. The report sets `published_checkpoint` to `false`.
6. Otherwise the head must sit exactly at the snapshot base; a head above the base with no compatible checkpoint stops the conversion with `MissingCheckpoint` and names resync. The step verifies the retired archive from the source: `headers.dat` must hold exactly the pinned heights with linkage and proof of work, and `coins.dat` must stream to the pinned height, hash, and `hash_serialized` commitment. A failure stops the conversion with `SnapshotArchiveInvalid` and writes no marker. The step then publishes a checkpoint generation at the base from the converted engine coins, with the verified header tree and a coin scan that must equal the pinned commitment, and writes `CURRENT` last.
7. It carries the full-revalidation marker when present, removes scratch, and writes `<to>/CURRENT_SCHEMA` as `9\n` last.

The node resumes from the published checkpoint engine and the durable head without replaying from genesis. The published coin statistics are the node's own local scan of the converted coins, cross-checked against the pinned commitment during publication, and carry no external verification claim.

Epoch 4 and 5 runs convert checkpoint generation images to the target engine and do not copy the retired snapshot archive. An epoch 3 run replays the suffix from the verified checkpoint, publishes a converted checkpoint, and finalizes snapshot state. All three routes rewrite block records and recode undo rows before they publish marker `9`.

## Checkpoint image conversion

For sources from epoch 4 through 9, the converter MUST convert each generation's `chainstate/` engine image under `chainstate-checkpoints/` and `assumeutxo-historical-checkpoints/` to the target backend. It MUST preserve the logical generation identity and the headers and coinstats artifacts. It MUST recompute the manifest's engine artifact from the completed destination image and preserve all other manifest fields. It MUST compute the rewritten manifest's digest and rebind the selected `CURRENT` and any durable-head historical checkpoint references to that digest. Before each rebind, it MUST match the reference to the exact authenticated source identity: checkpoint root, generation, and manifest digest. An unmatched reference MUST stop conversion. The converter MUST leave the source unchanged. It MUST verify each image's family row counts and digests before schema publication. It MUST sync all target image files, rewritten manifests, new bindings, and their directories before final `CURRENT_SCHEMA` publication. A generation without an engine image MUST remain without one. The report MUST identify each converted image by its checkpoint root and generation.

## Epoch 3 to 4 conversion

Epoch 4 is retired. The `3 -> 4` step runs within `3 -> 9`, before snapshot finalization. The namespace copy recodes undo rows to the version 3 explicit form. The converter rewrites the block files before replay. After replay and head-extent validation, it compacts undo using the verified copy of the block bodies. Its report reads `source_epoch: 3, target_epoch: 9`.

The `3 -> 4` step runs these actions in order:
1. It selects the current checkpoint generation under `chainstate-checkpoints/` and verifies its manifest SHA-256 against the `CURRENT` reference. A missing or invalid generation stops the conversion.
2. It reads the retired `utxo-v4.dat` artifact of that generation with the retained v4 reader. It sorts the coins by txid and bulk-ingests them into the engine `coins` keyspace.
3. It reads the durable head from the converted store. The head height MUST be at or above the checkpoint height.
4. It replays each height from the checkpoint height plus one through the durable head height. It reads block bodies and version 3 undo rows for each height. A missing body or undo row stops the conversion with `MissingBlockData` for that height. The copied undo rows are recoded from version 1 to version 3 before replay.
5. It normalizes the retired BIP30 overwrite undo rows, scans the destination coins, and requires their statistics to agree with the replay and durable head. It checks the rebound head extent and compacts undo against the recoded blocks before it computes the final `UndoData` digest. It recomputes the `coins` family digest and the recoded `UndoData` digest for the verification report, publishes the converted checkpoint described below, and carries any legacy full-revalidation marker.
6. It writes `<to>/CURRENT_SCHEMA` as `9\n` last.

An epoch 4 datadir has no chainstate journal. The node writes no `chainstate-journal/` directory, and the `3 -> 4` step does not create one. That step reads a legacy `chainstate-journal/` only to carry a leftover full-revalidation marker to the target root; it does not clear the source marker.

The `3 -> 4` conversion does not copy `chainstate-checkpoints/`. It reads the selected source generation and publishes an engine-backed generation in the target (see Publication below). Epoch 4 coin state comes only from the `coins` keyspace. Its checkpoints contain a `chainstate/` engine image and no `utxo` artifact.

The `3 -> 9` run carries `chainstate-journal/full-revalidation` to `<to>/full-revalidation` when the source has it. The `4 -> 9` and `5 -> 9` runs carry an existing root-level `full-revalidation` marker to the target root, or fall back to the journal marker when the root has none. Runs from epochs 6 through 9 carry the root marker when present. These paths reject a marker larger than 9 bytes, preserve its bytes, fsync the copy and target directory, and write it before `CURRENT_SCHEMA`. The report lists it under `carried_markers`. A carried root marker still forces full revalidation from cold.

Each epoch-3 `assumeutxo-historical-checkpoints/gen-*` generation that has a `utxo-v4.dat` also gets a `chainstate/` engine image written from that file, with the coins in the `coins` keyspace. In the target generation, the converter rewrites the manifest without a `utxo` artifact, fsyncs it, removes `utxo-v4.dat`, and syncs the generation directory. It rebinds the target historical `CURRENT` and any validating durable-head checkpoint reference to the rewritten manifest digest only after matching the original source reference; an unmatched reference stops conversion. The target manifest is changed and the retired payload is removed; the source generation and its references remain untouched.

Publication. When the durable head equals the newest source checkpoint, the `3 -> 4` step publishes an engine-backed checkpoint generation under `chainstate-checkpoints/`. It copies the source headers and coinstats artifacts byte-for-byte, writes a manifest with no `utxo` artifact, captures the converted chainstate engine as `chainstate/`, and writes `CURRENT` last. When the durable head is above the checkpoint, the step publishes a generation through the node's own checkpoint publisher. The header tree is the source checkpoint's tree extended with the replayed suffix headers, each checked for proof of work, prev-hash linkage, and the contextual header rules; a failure stops the conversion with a typed error. Its coinstats are the scan of the converted `coins` keyspace at the durable head, and the step requires that scan to agree with the replayed stats (count, amount, MuHash, and chain_tx_count) before it publishes; a mismatch stops the conversion before any `CURRENT` is written. These coinstats are the node's own local computation, the same kind every node checkpoint carries; they are not an external or AssumeUTXO commitment. The target generation replaces the source checkpoint as the resume point without copying the retired generation into the target. The report sets `published_checkpoint` to `true` in both cases, and the node resumes from the checkpoint engine and the durable head without replaying from genesis unless a full-revalidation marker requires a cold start.

Equal-head publication streams authenticated headers and coinstats through a fixed 16 KiB buffer, including valid header artifacts larger than 64 MiB. Each artifact's length and SHA-256 must match the source manifest before its temporary target file is synced, atomically renamed, and its directory synced. Artifact size does not introduce an additional whole-file publication limit; the canonical checkpoint validation bounds still apply. `CURRENT` remains the final checkpoint selection point.

## Owner-local versions and degrade behavior
Authoritative startup never fails because of an owner-local version. The consensus quarantine record (`consensus-quarantine.json`, format 1, recovery contract `RCV-16`) is owner-local and outside `CURRENT_SCHEMA`. A rejected record stays in place, and the node starts with the consensus quarantine set. Only an operator clear moves the record to `consensus-quarantine.cleared.json`. Rejected owner-local artifacts are preserved and quarantined, with one exception: the rebuildable derived index namespace follows `IDX-05`. Fee estimator state degrades to insufficient-data status (never a fabricated rate or confidence). Peer discovery is the canonical AddrMan v1 per [P2P compatibility section 7](p2p-compatibility.md#7-deviation-ledger). AddrMan keeps its own schema version 1 until first release. Unmarked development snapshots are preserved byte-for-byte, never migrated; corrupt files disable replacement while startup continues. Mempool snapshots carry a mempool-owned version, genesis identity, and checksum. Rejected candidates move intact to `mempool-snapshot-rejected-*` and never block Chainstate. An unreadable or unquarantinable candidate blocks replacement. The gateway revalidates against recovered Chainstate while fee-estimator history stays independent. The index durability marker (`[0x00, b'V']`, format 11, covering key layout, row-value widths, and the tail log record layout) is the hard gate. A mismatch refuses open. Worker startup closes the rejected store, publishes and syncs a `.txindex.reset` intent in the data root, then removes and recreates only that namespace for rebuild. A valid interrupted full-capability reset claim uses the same path. A pending intent completes before backend open. Unknown intents and malformed reset claims are preserved and refused. Ordinary backend errors do not authorize removal. Live selective resets keep their conditional row purge. The affected capability reports unavailable or rebuilding and rebuilds from retained canonical blocks and undo. Format 10 stores each spend independently of funding creation: `generation_BE8 || funding_txid_32 || vout_BE4 || spending_height_BE4` maps to `spending_ordinal_BE4`, and the spender transaction directory resolves only the spending occurrence. Format 9 rows already omitted spend events when funding creation was outside retained coverage, so conversion of those rows cannot recover the missing events. The owner-local rebuild is required. This index-only change does not change `CURRENT_SCHEMA` and provides no in-place conversion or dual reader.

`rebuild-index` MUST refuse any `.txindex.reset` entry before it opens the backend. Complete node startup recovery before an offline rebuild. Unknown intents require operator inspection and are not removed by the converter.

For `rebuild-index` and snapshot import, the reader must be able to list the archive directory if it exists. For `rebuild-index`, the same rule applies to `chainstate`. A file or a broken link in place of the directory causes an error.

Each `blk*.dat` entry must use the unsigned 32-bit file number in decimal. Pad numbers shorter than five digits with leading zeros. For example, `blk00007.dat` and `blk100000.dat` are valid. The reader rejects extra leading zeros such as `blk000007.dat` even on an empty file. This prevents two names from selecting the same file number.

`rebuild-index` stages rows in memory and in an exclusively created `txindex_rebuild_scratch/run-<id>` directory. Reserve space for the old index and the scratch files at the same time. The converter builds the script dictionary, postings and statistics, completes each sorted merge and, on RocksDB, writes the table files before reset. It removes only its own run directory and, if it created the parent, the empty parent. It never sweeps previous runs.

Keep the node stopped until the rebuild finishes. A staging failure leaves the prior index intact. A reset error means the old index may already have been replaced. After reset, ingestion installs the RocksDB tables or reads the sorted rows into the other backends. Ingested rows alone do not publish a synced generation. A publication error can mean the write landed but its durability was not confirmed. After a reset, ingestion or publication error, correct the cause and rerun `rebuild-index` offline.

A scratch cleanup warning names the leftover path separately from the rebuild result. If the index was published, do not repeat the reset for a cleanup warning. Inspect the reported path with the node stopped before removing any leftover files.

[`IDX-05`](../contracts/indexing.md#idx-05-restart-reconciliation-and-schema-version-refusal) owns the `rebuild-index` rules for a pruned datadir: the coverage start at the executed prune frontier, the refusals, and the compact-filter rule.
## Current persisted formats
KV chainstate uses the current durable layout with no translation layer; block files use `BRSZ` records with 64 KiB zstd chunks; undo uses the current codec. RocksDB is always compiled and is the default engine. SurrealKV and libmdbx are optional. Only `tools/storage-convert` retains Fjall and redb to read retired datadirs. In retired epoch 6, block files used uncompressed `BRSB` records. Epochs 6 and 7 used undo version 2 with full outpoints. In epoch 9, authoritative coin state lives in the engine `coins` keyspace (`ColumnFamily::Coins`). Only the key stores the txid. No utxo v4 checkpoint coin image or chainstate journal carries this state. The resident `UtxoSet` is a rebuilt scan image primed from the engine coin store, never a durable authority. Restart uses ordinary checkpoints. The retired `assumeutxo/` coin and header archive is not read by the node. In retired epoch 5, authoritative coin state was the engine `coins` keyspace with the snapshot archive as the restart fallback and undo format version 1. In retired epoch 4, authoritative coin state was the engine `coins` keyspace with the snapshot archive as the restart fallback. In retired epoch 3, authoritative coin state was the resident `UtxoSet` (256-shard packed `UtxoRecord` per txid) backed durably by utxo v4 checkpoint artifacts and the chainstate journal. The offline converter verifies per-family digest equality between source copy and destination across persistent namespaces, except the families that conversion changes. The digest for `UndoData` covers the version 3 bytes. The suffix publication's coinstats are local to the converter run, cross-checked against the replay, and carry no external verification claim. Body-index rows must decode to 16-byte positions (lazy per-read validation; non-decoding rows are `IncompatibleData`). Magic, version, hash, checksum, ancestry, and semantic checks detect corruption in the current format only. They are not migration machinery.
## Approved checkpoint header compatibility
The writer MUST emit version 2 (`HEADER_VERSION = 2`); the reader MUST read versions 1 and 2 (`read_headers` gated by `is_readable_version` in `crates/chain/src/checkpoint/headers.rs`; `ACTIVE_ONLY_HEADER_VERSION = 1`). Version 1 holds active ancestry only; version 2 adds replayable side-branch headers. Both MUST pass manifest, digest, ancestry, commitment, and historical-header checks; side-header replay MUST NOT change the restored best tip. Unknown versions and corrupt artifacts MUST fail closed; the reader MUST NOT reset or convert an old artifact. No other legacy reader or migration is authorized.
## Schema changes
A change is breaking when a current binary cannot parse or safely interpret bytes written by another version (column-family names/discriminants, key/value layouts, block/undo records, every covered surface). Every breaking change increments the epoch and adds a matching `tools/storage-convert` step. The node keeps one current reader and writer, retains integrity tests for the current format, and documents replay or conversion into a separately named directory. The node must increment the datadir schema epoch when changing the bitcoin-rs-coinstats-v1 codec identifier or encoding. `Cold` is only the no-committed-head result (including an unpublished first write), never a compatibility mode.
| Epoch | Change | Status |
| --- | --- | --- |
| `0` | Initial baseline; unmarked non-empty datadirs are implicit epoch `0` and refused | retired |
| `1` | Head carries AssumeUTXO anchor, lifecycle, pending-validation and checkpoint references (frame version 3) | retired |
| `2` | Head binds checkpoint generation to publication-time manifest SHA256 (frame version 4) | retired |
| `3` | Engine set: RocksDB (default, always compiled), optional SurrealKV and libmdbx; Fjall and redb removed | retired |
| `4` | Coins in the engine `coins` keyspace; no chainstate journal; new checkpoints carry no utxo v4 coin image | retired |
| `5` | Snapshot activation publishes a checkpoint at the snapshot base; the `assumeutxo/` coin and header archive is removed and restart requires the checkpoint | retired |
| `6` | Undo records hold only spent coins (`UNDO_FORMAT_VERSION = 2`); created outputs are derived from block bytes | retired |
| `7` | Block file records hold the body as 64 KiB zstd chunks (`BRSZ`); body positions and the head body extent name the new offsets | retired |
| `8` | Undo records store no outpoint for a spent input and use the compressed coin fields (`UNDO_FORMAT_VERSION = 3`) | retired |
| `9` | The `coins` key supplies the txid. The value omits the 32-byte txid prefix in both live chainstate and checkpoint images. | current |
## Removed settings and changed input syntax
Removed settings get no alias and changed grammars pin old spellings; no epoch moves and no datadir is touched. TOML unknown keys fail startup (the generated reader names accepted keys). CLI unknown flags fail parsing; `BITCOIN_RS_*` unknown variables are skipped. `bitcoin.conf` reads the aliases in `crates/node/src/options.rs` plus the special `listen` setting. It ignores unmapped keys. Removed with no replacement: the `fast` validation mode (`--validation-mode fast`, `BITCOIN_RS_VALIDATION_MODE=fast`, TOML `validation_mode = "fast"`; the accepted values are `full` and `assume-valid`). Removed runtime storage backends: `--storage-backend fjall` and `--storage-backend redb` (`BITCOIN_RS_STORAGE_BACKEND=fjall|redb`, TOML `storage_backend = "fjall"|"redb"`); the accepted values are `rocksdb` (the default, always compiled), `surrealkv` (with the `surrealkv` feature), and `mdbx` (with the `mdbx` feature). Retired backends fail configuration validation with `unsupported storage backend <value>`, while the datadir refusal on incompatible datadir bytes names `bitcoin-rs-storage-convert`. Also removed: `--index-rollback-rebuild-cutover` / `BITCOIN_RS_INDEX_ROLLBACK_REBUILD_CUTOVER` / `index_rollback_rebuild_cutover` (owner: derived index runtime `DEFAULT_ROLLBACK_REBUILD_CUTOVER`, currently `100_000`). Also removed: flat per-topic `zmqpub*` keys with `...hwm` variants (ZMQ is TOML-only, grouped by endpoint; legacy flat keys are hard-rejected, never translated). `script_index` inputs (`--scriptindex`, `BITCOIN_RS_SCRIPTINDEX`, TOML `script_index`) accept `utxo`/`full` plus booleans (`true`/bare flag = `full`, `false` = disabled); any other value is a hard error; `--script-index` stays supported. Index capability semantics are owned by `docs/contracts/indexing.md` (`IDX-02`).
Also removed with no replacement in epoch 4: the `[chainstate_journal]` TOML table and the `BITCOIN_RS_CHAINSTATE_JOURNAL*` variables. A `[chainstate_journal]` table fails startup as an unknown key, like any other unknown TOML key.
