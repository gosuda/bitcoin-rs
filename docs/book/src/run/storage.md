# Storage and memory

RocksDB is the mandatory default storage engine, always compiled into the binary. `fjall` and `redb` are removed from runtime; legacy epoch-2 datadirs are migrated offline using `tools/storage-convert` (see the [datadir format policy](https://github.com/gosuda/bitcoin-rs/blob/main/docs/policies/db-migration.md)). Engine crate ownership and feature-forwarding rules are owned by `ARCH-02` and `ARCH-03` in the [architecture contract](https://github.com/gosuda/bitcoin-rs/blob/main/docs/contracts/architecture.md). Transcripts below write `$DATA` for the data directory you pass to `--data-dir`.

## Choose a backend

```sh
$ timeout 5 ./target/release/bitcoin-rs --network regtest --data-dir $DATA \
  --p2p-listen 127.0.0.1:0 --rpc-bind 127.0.0.1:0 --dns-seeds-enabled=false \
  --storage-backend rocksdb
```

It starts and names `"backend":"rocksdb"` in the storage line.

The accepted values are `rocksdb` (the default, always compiled), `surrealkv` (build with `bitcoin-rs-node/surrealkv`), and `mdbx` (build with `bitcoin-rs-node/mdbx`). An unknown name is rejected before startup:

```sh
$ ./target/release/bitcoin-rs --storage-backend bogus --network regtest --data-dir $DATA
error: invalid value 'bogus' for '--storage-backend <STORAGE_BACKEND>': unsupported storage backend bogus
```
Retired backends `fjall` and `redb` are rejected before startup with the same `unsupported storage backend <value>` error.

If a data directory was initialized by one engine and reopened with another, the node detects the engine mismatch and refuses startup with `<namespace> was created by <found>; start with --storage-backend <found> or convert with bitcoin-rs-storage-convert` (use `bitcoin-rs-storage-convert --from <old> --to <new> --to-engine <engine>` to migrate between engines).

In prior builds where `rocksdb` was an optional feature, running without `--features rocksdb` produced:

```sh
$ ./target/release/bitcoin-rs --storage-backend rocksdb --network regtest --data-dir $DATA
Error: unsupported storage backend rocksdb
```

In the current runtime, RocksDB is always compiled in, so a separate `--features rocksdb` flag is no longer required. Historical epoch-2 datadirs wrote `chainstate/0.jnl` plus numbered `chainstate/keyspaces/` (`fjall`) or `chainstate/redb.db` (`redb`); current epoch-9 datadirs on the default `rocksdb` backend write native RocksDB files (including `chainstate/CURRENT`).

The backend appears in the startup line:

```
{"timestamp":"...","level":"INFO","fields":{"message":"opened storage backend with effective cache capacities","backend":"rocksdb","chainstate_dir":"$DATA/chainstate","chainstate_cache_bytes":471859200,"txindex_cache_bytes":0,"total_cache_bytes":471859200},"target":"bitcoin_rs_node::state::open"}
```

## dbcache

`--dbcache-mb` sets the storage-engine cache budget in MiB. The default is 450 MiB. The value is clamped between 16 MiB and 1 TiB.

```sh
$ timeout 5 ./target/release/bitcoin-rs --network regtest --data-dir $DATA \
  --p2p-listen 127.0.0.1:0 --rpc-bind 127.0.0.1:0 --dns-seeds-enabled=false \
  --dbcache-mb 1 2>&1 | grep -o 'chainstate_cache_bytes":[0-9]*,"txindex_cache_bytes":[0-9]*,"total_cache_bytes":[0-9]*'
chainstate_cache_bytes":16777216,"txindex_cache_bytes":0,"total_cache_bytes":16777216
```

With the transaction index enabled, the budget splits 80 percent to chainstate and 20 percent to the index cache:

```sh
$ timeout 5 ./target/release/bitcoin-rs --network regtest --data-dir $DATA \
  --p2p-listen 127.0.0.1:0 --rpc-bind 127.0.0.1:0 --dns-seeds-enabled=false \
  --dbcache-mb 500 --txindex=true 2>&1 | grep -o 'chainstate_cache_bytes":[0-9]*,"txindex_cache_bytes":[0-9]*,"total_cache_bytes":[0-9]*'
chainstate_cache_bytes":419430400,"txindex_cache_bytes":104857600,"total_cache_bytes":524288000
```

A value above the ceiling clamps to 1 TiB:

```sh
$ timeout 5 ./target/release/bitcoin-rs --network regtest --data-dir $DATA \
  --p2p-listen 127.0.0.1:0 --rpc-bind 127.0.0.1:0 --dns-seeds-enabled=false \
  --dbcache-mb 2000000 2>&1 | grep -o '"total_cache_bytes":[0-9]*'
"total_cache_bytes":1099511627776
```

dbcache is a storage cache budget, not a process memory cap. The active block download window allows up to 256 blocks. The shared block-image ingress allowance is 384 MiB by default or 2,176 MiB with fast sync. The signals that attribute staged bytes are backlog gauges, not an RSS reading; [`OBS-01`](https://github.com/gosuda/bitcoin-rs/blob/main/docs/observability.md) owns that boundary.

## Pruning

`--prune-target-mb` turns on pruning when it is greater than zero. A pruned node advertises `NETWORK_LIMITED` instead of `NETWORK`, and `getblockchaininfo` reports `"pruned": true`.

Pruning is not compatible with the transaction, script, or compact-filter indexes:

```sh
$ timeout 5 ./target/release/bitcoin-rs --network regtest --data-dir $DATA \
  --p2p-listen 127.0.0.1:0 --rpc-bind 127.0.0.1:0 --dns-seeds-enabled=false \
  --prune-target-mb 600 --txindex=true
Error: transaction, script and compact-filter indexing are not compatible with -prune
```

The process exits with status 1. Pruning keeps a reorg safety margin of 288 blocks below the applied tip, so a recent reorg can still disconnect and reconnect. Older block bodies are removed; a query that needs them reports the history unavailable instead of returning an empty success.

## Schema and migrations

The authoritative format has one current epoch, `9`, recorded in `CURRENT_SCHEMA`. The node does not migrate, translate, or repair an incompatible directory in place. It refuses to open it and:

- preserves the directory untouched,
- reports `incompatible_schema` when the marker, epoch, or referenced bytes do not match,
- requires a separately named data directory and a fresh replay, or an implemented offline conversion step, for a format change.

Owner-local state carries its own versions. Rejected mempool snapshots move intact to a `mempool-snapshot-rejected-*` directory; a fee estimator with no usable history reports insufficient data. Those cases never move `CURRENT_SCHEMA`.

> **Warning** An epoch change is not an in-place upgrade. Stop all node processes and prevent changes to the source and target trees throughout conversion. Keep the old directory, use a distinct empty destination for each run, and make sure the target has space for the whole converted datadir.

Epochs 3 through 8 convert to epoch 9 in one run. Epochs 3 through 6 rewrite uncompressed block files; epoch 7 copies block files byte-for-byte, and epoch 8 copies block files and undo rows byte-for-byte. The converter recodes undo records to version 3 for epochs 3 through 7. An undo record keeps its outpoints when the block body is absent.

An epoch 2 source needs two runs. Run `bitcoin-rs-storage-convert --from <epoch-2-dir> --to <epoch-3-dir> --to-engine rocksdb` and inspect its JSON verification report. Then run `bitcoin-rs-storage-convert --from <epoch-3-dir> --to <epoch-9-dir> --to-engine rocksdb` and inspect that report before switching directories. Do not start the current node on the intermediate epoch 3 directory. A datadir older than epoch 2 or without a marker needs a resync.

The `3 -> 4` step needs a complete checkpoint and the block bodies and undo rows that replay its suffix to the durable head. It moves the coins from the checkpoint coin image into the engine `Coins` keyspace and publishes an engine-backed checkpoint. If these inputs are absent, use a separate directory and replay from scratch.

The epoch 3 run carries a legacy `chainstate-journal/full-revalidation` marker to the target root. The epoch 4 and 5 runs carry an existing root marker or fall back to the journal marker. Conversions from epochs 6 through 9 carry the root marker if present. This includes engine changes within epoch 9. These paths reject markers larger than 9 bytes. See the [datadir format policy](https://github.com/gosuda/bitcoin-rs/blob/main/docs/policies/db-migration.md) for the conversion procedure and [`RCV-09`](https://github.com/gosuda/bitcoin-rs/blob/main/docs/contracts/recovery.md) for the fresh-replay and schema-refusal rule.

## Next

See what recovery does after a crash: [Sync, recovery, and pruning](sync-and-recovery.md).
