# Mempool policy

Use `getmempoolinfo` to check the policy that the node enforces. The example and limits below show the defaults. [Persistence](#persistence) covers automatic restart snapshots and the authenticated RPCs for saving and importing transactions.

## What the node enforces

`getmempoolinfo` projects the enforced snapshot:

```
$ curl -s --user book:bookpass --data-binary '{"jsonrpc":"2.0","id":30,"method":"getmempoolinfo","params":[]}' -H 'content-type: application/json' http://127.0.0.1:45869/ | jq '.result'
{
  "bytes": 0,
  "fullrbf": true,
  "incrementalrelayfee": 0.000001,
  "limitclustercount": 64,
  "limitclustersize": 101000,
  "loaded": true,
  "maxdatacarriersize": 83,
  "maxmempool": 300000000,
  "mempoolminfee": 0.000001,
  "minrelaytxfee": 0.000001,
  "optimal": true,
  "permitbaremultisig": true,
  "size": 0,
  "total_fee": 0.0,
  "unbroadcastcount": 0,
  "usage": 0
}
```

`getnetworkinfo` reports the same configured minimum and incremental fees in BTC/kvB.

Those values come from `MempoolLimits::default()` and the enforced standardness policy:

| Limit | Value |
| --- | --- |
| Total pool capacity | 300,000,000 bytes of estimated usage. |
| Minimum relay fee | 100 sat/kvB, charged on modified fees with integer truncation. |
| Incremental relay fee | 100 sat/kvB. |
| Cluster count | 64 transactions per connected component. |
| Cluster size | 101,000 vbytes, equal to 404,000 sigop-adjusted weight units. |
| Replacement work bound | At most 100 direct-conflict clusters. |
| Expiry | Entries strictly older than 336 hours expire after committed admission and during reorg trim. |
| Data carrier | At most 83 bytes. |
| Bare multisig | Permitted. |
| Full RBF | Always on; signaling does not decide admission. |
| Ordering | Exact graph ordering, reported as `optimal: true`. |

Sigops are bounded per transaction at 16,000 BIP141 cost. Policy weight is `max(wire_weight, sigops * 20)`, and policy vsize is that weight divided by four, rounded up. An unconfirmed parent and child must agree on whether they use version 3. For version 3, a root is at most 10,000 adjusted vbytes, a child at most 1,000, and at most one unconfirmed ancestor and one descendant are allowed. Ephemeral dust allows one dust output only when both base and modified fees are zero, and a child must spend all of it.

`submitpackage` accepts a singleton or one child after up to 24 independent direct parents (at most 25 transactions), with Core individual-first partial acceptance. Package replacement is limited to singletons and one-parent, one-child packages (including eligible TRUC siblings), not multi-parent packages. Capacity trimming can evict lower-ranked resident chunks and refuses before insertion if trimming would remove a new member. `testmempoolaccept` previews without mutating membership, the estimator, or relay state.

## Where this differs from Core

These differences are deliberate:

- Full RBF is unconditional. BIP125 metadata is still reported when present, but it does not gate replacement.
- There are no separate 25-ancestor, 25-descendant, or ancestor-size admission limits. The cluster count and cluster size bounds replace them.
- Capacity accounting uses dynamic memory usage in bytes, not virtual size. Refusal is atomic; Core's speculative insert-and-trim side effects are not reproduced.
- Graph linearization is exact-optimal and does not emulate Core's bounded work-budget search or transient tie decisions.
- The rolling minimum fee follows Core's eviction and trim bumps and post-block decay, measured against the same usage.
- Package submission is narrower than Core's, as described above.
- The node has no wallet, so wallet RPC and wallet-funded replacement do not exist.

Replacement errors include `insufficient fee`, `replacement-failed`, `too many potential replacements`, `TRUC-violation`, and `too-large-cluster`. TRUC fee and count failures append ` (including sibling eviction)`. These strings and the boundaries are owned by [docs/policies/mempool-policy.md](https://github.com/gosuda/bitcoin-rs/blob/main/docs/policies/mempool-policy.md) and the [mempool policy contract](https://github.com/gosuda/bitcoin-rs/blob/main/docs/contracts/mempool-policy.md). Process tests compare named cases against the pinned Core settings; they do not claim default or performance equivalence.

## Persistence

`--persist-mempool` defaults to `true`. The TOML key is `persist_mempool`; the environment name is `BITCOIN_RS_PERSIST_MEMPOOL`.

With persistence enabled, the node reads `<data-dir>/mempool-snapshot.dat` at startup. It saves the live pool automatically on clean shutdown if teardown has not failed and the node is not closed for recovery. There is no periodic save. Fee-estimator history is stored separately in `fee-estimator-history.dat`.

Two settings control the file size and the time available to restore or import transactions:

- `--mempool-snapshot-max-mb` caps the file at 64 MiB by default.
- `--mempool-snapshot-restore-timeout-secs` sets a cooperative deadline for startup restore and live import. The default is `max(60, max_mb)` seconds, or 64 seconds at the default size.

The node revalidates saved transactions against the chain. If not all transactions fit when saving, the node keeps complete families within the budget. If startup cannot decode a snapshot, the node leaves it in place and starts with an empty pool. A later save moves an invalid regular file to a `mempool-snapshot-rejected-*` directory before replacing it. A fresh node logs:

```
INFO bitcoin_rs_node::state::open: no mempool snapshot; starting with an empty pool status="missing"
```

> **Warning**: This snapshot is not a durable transaction store. A crash or `kill -9` skips the shutdown save, and a node that starts empty does not rebroadcast transactions it no longer holds. Submit important transactions through a path that can retry.

### Save or import while the node runs

Use the authenticated management listener with persistence enabled. With `--persist-mempool=false`, both methods return `-32603` and leave the file untouched. Send `"params":[]` for either method. Both use the same native `mempool-snapshot.dat` in the node's data directory. Neither accepts a filename, path, or options. The format is not compatible with Core's `mempool.dat`.

- `savemempool` writes a snapshot of the live pool with a cooperative 10-second deadline. Its result is `{"filename":"mempool-snapshot.dat"}`, not an absolute path.
- `importmempool` reads that file without clearing the live pool. It checks eligible transactions individually, parents first. It does not apply saved fee deltas or restore pending broadcast flags. A missing file returns `-5`.

Only one save or import can run at a time. If another snapshot operation is in progress, the call returns `-1` without waiting.

Check the import report before retrying. `candidates` counts the saved transactions. `imported` counts new admissions. `skipped` counts all other candidates, including `limited` candidates that exhausted admission retries. If `timed_out` is true, the node keeps the transactions it already admitted. A retry skips transactions already in the pool.

## Inspect and test

`getrawmempool` lists txids or verbose entries. `getmempoolentry` returns one entry, and `getmempoolancestors` and `getmempooldescendants` read the cluster in both directions. `getmempoolinfo` reports `loaded`, `usage`, and the current `mempoolminfee`.

Preview a transaction before broadcast:

```
$ curl -s --user book:bookpass --data-binary "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"testmempoolaccept\",\"params\":[[\"$hex\"]]}" -H 'content-type: application/json' http://127.0.0.1:45869/ | jq '.result[0]'
{
  "allowed": false,
  "reject-reason": "script-verify-flag-failed",
  "txid": "62ec9f19431503e7dca3db0ca892a9dafbd43e06d8b75f244b1306cf2c73241a",
  "wtxid": "62ec9f19431503e7dca3db0ca892a9dafbd43e06d8b75f244b1306cf2c73241a"
}
```

Rejected preview rows omit fee and size. Accepted rows carry the modified effective feerate and wtxid. Unfinished package rows carry only txid, wtxid, and an optional `package-error`. A transaction above the standard weight parses normally and previews as one rejected row with `reject-reason` and `reject-details` both `tx-size`; the request itself answers 200 (`testmempoolaccept_reports_core_tx_size_on_the_oversize_row`).

The operator-facing differences are mapped in [docs/policies/mempool-policy.md](https://github.com/gosuda/bitcoin-rs/blob/main/docs/policies/mempool-policy.md). Admission, publication order, and preview purity are owned by the mempool contracts starting at [POL-02](https://github.com/gosuda/bitcoin-rs/blob/main/docs/contracts/mempool-policy.md). Mutation publication order is owned by [docs/contracts/mempool-mutations.md](https://github.com/gosuda/bitcoin-rs/blob/main/docs/contracts/mempool-mutations.md).

Next: [Configuration keys](../reference/config-keys.md) lists the persistence keys in TOML and environment form.
