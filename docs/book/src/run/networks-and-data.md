# Networks and the data directory

The node writes all persistent state under one data directory. Select the network with `--network`; the directory defaults to `.bitcoin-rs` in the current working directory. Transcripts and layouts below write `$DATA` for that directory.

## Networks and default ports

| Network | P2P port | RPC port |
| --- | --- | --- |
| `mainnet` | 8333 | 8332 |
| `testnet3` | 18333 | 18332 |
| `testnet4` | 48333 | 48332 |
| `signet` | 38333 | 38332 |
| `regtest` | 18444 | 18443 |

`--network` also accepts `main` and `bitcoin` for mainnet, `test` and `testnet` for testnet3, and `drynet4`. `drynet4` is a test selection that uses mainnet consensus rules, its own P2P magic, DNS seeds off, and one fixed peer at `drynet4.drivechain.dev:8533`.

The data directory is not partitioned by network. Two networks pointed at the same directory will not open each other's chainstate; startup validates the root's network pin in the [architecture contract](https://github.com/gosuda/bitcoin-rs/blob/main/docs/contracts/architecture.md). Give each network its own directory.

## What the node creates

A fresh regtest node on an empty directory produces this layout at height zero:

```text
$DATA
├── .cookie
├── .lock
├── .process-epoch.lock
├── CURRENT_SCHEMA
├── blocks/
│   └── blk00000.dat
├── chainstate/
│   ├── CURRENT
│   ├── LOCK
│   ├── LOG
│   ├── MANIFEST-*
│   ├── OPTIONS-*
│   └── ...
└── process-epoch
```

A clean shutdown adds the checkpoint and the owner-local files:

```text
├── applied-tip-witness.json
├── chainstate-checkpoints/
│   └── CURRENT
├── fee-estimator-history.dat
└── mempool-snapshot.dat
```

`CURRENT_SCHEMA` holds the authoritative chainstate format epoch. The current epoch is `9`, written as `9` followed by a newline, as defined by `CURRENT_SCHEMA_VERSION` in `crates/storage/src/checkpoint/fs.rs` and the [datadir format policy](https://github.com/gosuda/bitcoin-rs/blob/main/docs/policies/db-migration.md). It is written and synced before any authoritative store opens. Owner-local artifact versions do not change this marker.

A regtest data directory created with `--bip360-p2mr-experiment` also holds `RULE_PROFILE`. It identifies the exact rules that validated the chain. The node opens the directory only with the same experiment enabled. Older regtest-only experiments wrote `bip360-p2mr` or `bip360-p2mr-pqsig` to `RULE_PROFILE`. Startup refuses both markers under both the `bitcoin` profile and the revised BIP360 profile, on every network, before storage opens, with or without `--bip360-p2mr-experiment`. The refusal happens before recording a replacement profile or allocating `process-epoch`; `RULE_PROFILE` keeps the old bytes. Keep the old directory unchanged if you need it with the matching old build, and start the BIP360 version 0.13.0 experiment in a new, empty regtest directory.

`.lock` is the data-directory lock. `process-epoch` is a monotonically increasing number written at startup, and `.process-epoch.lock` guards it. A corrupt `process-epoch` refuses startup instead of reusing an epoch.

`chainstate/` is the authoritative chainstate store. With the default `rocksdb` backend it holds native RocksDB files. The exact file set varies with the RocksDB version; `CURRENT` marks the set. Coins live in the `coins` keyspace (`ColumnFamily::Coins`). A checkpoint directory is a point-in-time copy of those engine-native files and can therefore also hold engine-specific write-ahead logs, metadata, or transaction files not listed here. `blocks/` holds block body files. Each record has a `BRSZ` header and stores the block in 64 KiB chunks. A chunk is zstd-compressed, unless it is shorter than 1 KiB or compression does not make it smaller; then it is stored as raw bytes. Compressed chunks carry a zstd content checksum. Raw chunks have no content checksum.

`.cookie` is generated with mode `0600` and rotated before each listener starts. `applied-tip-witness.json` records the published applied tip. `chainstate-checkpoints/` holds published checkpoints, and `CURRENT` names the active generation.

When you enable onion or I2P inbound service, the node also writes keys under `overlay-<P2P-magic>/`, such as `onion.key` and `i2p.key`. Those files are create-once; an unreadable or damaged key fails startup rather than being regenerated. Back them up if you need to keep inbound addresses.

## What you may delete

Stop the node first. Then:

`.cookie` is safe to delete. The next start generates a new one.

`fee-estimator-history.dat` is owner-local. Deleting it discards fee estimation history; the estimator degrades to insufficient data and does not fabricate a rate.

`mempool-snapshot.dat` is owner-local. Deleting it starts the next run with an empty pool. It has no effect on chainstate, and the node logs `no mempool snapshot; starting with an empty pool` when it is absent.

`chainstate/`, `blocks/`, `chainstate-checkpoints/`, `CURRENT_SCHEMA`, and `process-epoch` are not independent caches. Removing one of them can leave a durable head that references missing bytes. The node then fails closed with `incompatible_schema` or a recovery error; it does not rebuild, reset, or repair in place.

Do not delete, rename, or edit `RULE_PROFILE`. The node cannot tell that it is gone. Without it, the node opens the data directory under the default rules with no error, and the experiment rule is then off for a chain that was checked with it on. To stop using the experiment, start a new data directory instead.

> **Warning** Do not delete `chainstate` or `blocks` to clear a startup error. Read the error, check `CURRENT_SCHEMA`, and follow the [datadir format policy](https://github.com/gosuda/bitcoin-rs/blob/main/docs/policies/db-migration.md). A full reset means moving the whole data directory aside, not deleting parts of it.

## Full reset

To start from nothing, stop the node and move the directory:

```sh
$ mv $DATA $DATA.old
```

Start with the same `--data-dir` path. An empty directory is created and initialized at the current schema. Keep the old directory until you no longer need its history; the node never deletes operator data on its own.

## Next

Choose a backend and size the cache: [Storage and memory](storage.md).
