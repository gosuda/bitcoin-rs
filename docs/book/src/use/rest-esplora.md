# REST and Esplora

Turn on REST with `--rest=true`. Esplora-compatible routes are served under `/api` and `/esplora` while `--esplora-enabled` is true: on the shared listener by default, or on the public listener with `--public-bind`. REST is off by default; those Esplora routes answer even when REST is off.

> **Warning**: REST and Esplora are unauthenticated, as in Core. Anyone who can reach the listener can read chain and mempool data and can POST a transaction. Keep the listener on loopback or behind your own access control.

## Enable and place the listeners

Any of these enables the `/rest/*` routes:

```
bitcoin-rs --rest=true ...
BITCOIN_RS_REST=true bitcoin-rs ...
```

In TOML set `rest = true`; in `bitcoin.conf` set `rest=1`.

Without `--public-bind`, one listener serves JSON-RPC, REST, and Esplora; the Esplora routes answer only while `--esplora-enabled` stays true. With `--public-bind`, that second listener serves REST and Esplora, and the `--rpc-bind` listener serves management JSON-RPC only. A JSON-RPC request sent to the public listener gets 404. `--esplora-enabled=false` turns off both Esplora namespaces on every listener with 404. `--esplora-broadcast-enabled=false` turns off broadcast `POST /api/tx` and backend `POST /esplora/tx` with 404 while reads keep working. When `--public-allowed-hosts` is set, the listener serving public routes checks `Host` before the toggles: an unknown or missing `Host` gets 403 even when a toggle would answer 404. Without `--public-bind`, when `--public-allowed-hosts` is set, this shared listener also applies the same 403 check to JSON-RPC before authentication. With `--public-bind` and `--public-allowed-hosts` set, the public listener refuses other `Host` values with 403. `--public-allowed-origins` echoes only a matching `Origin` in CORS; an empty list emits `*`.

REST disabled means `/rest/*` returns 404. It does not fall through to JSON-RPC:

```
$ curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:45871/rest/chaininfo.json
404
```

## REST routes

Routes are GET-only except for `POST /rest/getutxos.bin` and `POST /rest/getutxos.hex`. A format suffix selects the encoding: `.json` for `application/json`, `.hex` for `text/plain`, `.bin` for `application/octet-stream`.

- `/rest/tx/{txid}` checks the mempool first. It looks up confirmed transactions only when the transaction index is enabled.
- `/rest/block/{hash}` and `/rest/block/notxdetails/{hash}` return a block. The second form replaces transaction objects with transaction ids.
- `/rest/blockpart/{hash}.bin?offset=20&size=300` returns bytes 20 through 319 of the raw block. Use `.hex` for the same bytes in hexadecimal. Both bounds are required, and the range must be nonempty and fit in the block. Use `/rest/block/{hash}.bin` for the entire block.
- `/rest/chaininfo` returns a chain summary. It accepts JSON only.
- `/rest/mempool/info` and `/rest/mempool/contents` return the pool summary or its contents.
- `/rest/headers/{hash}?count=N` walks forward by height from an active-chain hash. `count` defaults to 5 and must be between 1 and 2,000. A hash that is not on the active chain returns an empty result.
- `/rest/getutxos/{txid}-{vout}...` looks up at most 15 outpoints. Add `/checkmempool` to include pool-created outputs, which carry Core's height sentinel `2147483647`.
- `/rest/blockhashbyheight/{height}` returns the active hash at that height.
- `/rest/deploymentinfo` reports native activation and script flags.
- `/rest/spenttxouts/{hash}` serves retained spent outputs. Pruned or uncertified undo is unavailable rather than empty.

These ran against a regtest node:

```
$ curl -s http://127.0.0.1:45869/rest/chaininfo.json | jq '{chain,blocks,bestblockhash}'
{
  "chain": "regtest",
  "blocks": 101,
  "bestblockhash": "51fe1358296693f404117437d98d059ab79e8548251c84564a461d133eeae813"
}
$ curl -s http://127.0.0.1:45869/rest/tx/2b0377553a272c9e56fcd932fc8d2e7b1358187b2814348e9cea7269d6eb0690.hex | head -c 80
020000000001010000000000000000000000000000000000000000000000000000000000000000ff
$ curl -s http://127.0.0.1:45869/rest/getutxos/checkmempool/2b0377553a272c9e56fcd932fc8d2e7b1358187b2814348e9cea7269d6eb0690-0.json | jq '{bitmap,chainHeight,value:.utxos[0].value,height:.utxos[0].height}'
{
  "bitmap": "1",
  "chainHeight": 101,
  "value": 50.00000000,
  "height": 1
}
$ curl -s "http://127.0.0.1:45869/rest/headers/3e9c8412d0f5dc91599df01fae2e7336f52e94bac9ddaf4402240b8f2abcbb01.json?count=2" | jq '[.[] | {height,hash}]'
[
  {
    "height": 1,
    "hash": "3e9c8412d0f5dc91599df01fae2e7336f52e94bac9ddaf4402240b8f2abcbb01"
  },
  {
    "height": 2,
    "hash": "448bbb50963ff7320fd9928b09ae4d6950403ebb84202d5d831fc6a64debc78f"
  }
]
```

`POST /rest/getutxos.bin` takes one boolean byte followed by a CompactSize count and that many outpoints: a 32-byte transaction hash in consensus byte order, then a little-endian `u32` output index. The `.hex` form takes the same bytes as hex. The body is capped at 2,048 bytes, and the decoded vector at 15 outpoints. This decoder intentionally corrects Core 31.1's string-length-prefix behavior, so byte-for-byte POST parity with Core is a declared deviation.

## REST status codes

- 400 for malformed hashes, heights, outpoints, `count` values, or POST bodies. `/rest/deploymentinfo/<hash>.json` also returns 400 for an unknown hash.
- 404 for an unknown route, a disabled REST gateway, a missing format suffix, or an unavailable block or transaction.
- 503 when the two shared materialization permits are busy or the chain generation is unstable during `/rest/getutxos/checkmempool`. Retry for a fresh view.
- 200 with an empty result for a headers hash that is not on the active chain: `[]` for JSON, an empty body for hex or binary, even when the header exists on a side branch.

A 404 from `/rest/tx` does not prove absence from the chain. With `--txindex=false`, even a confirmed transaction returns 404 after a mempool miss. With the index enabled, a miss returns 404, but an index error such as `Retry` or `Unavailable` returns 500.

## Esplora routes

`/api` is the public Esplora dialect. `/esplora` is the backend superset used by mempool. Both project the same node and index state. Requests inside `/api` never fall through to JSON-RPC, and unprefixed Esplora paths return 404 so `/` stays JSON-RPC. `/api/v1` belongs to the external mempool application, not to this node.

Public routes include:

- `/api/blocks/tip/height`, `/api/blocks/tip/hash`, `/api/blocks`, `/api/blocks/{start_height}`, and `/api/block-height/{height}`.
- `/api/block/{hash}`, `/api/block/{hash}/header`, `/api/block/{hash}/status`, `/api/block/{hash}/raw`, `/api/block/{hash}/txs`, and `/api/block/{hash}/txids`.
- `/api/tx/{txid}`, `/api/tx/{txid}/hex`, `/api/tx/{txid}/raw`, `/api/tx/{txid}/status`, `/api/tx/{txid}/merkle-proof`, and `/api/tx/{txid}/outspends`.
- `/api/address/{address}` and `/api/scripthash/{hash}` with `utxo`, `txs`, `txs/summary`, `txs/mempool`, and `txs/chain` subpaths.
- `/api/mempool`, `/api/mempool/txids`, `/api/mempool/recent`, and `/api/fee-estimates`.
- `POST /api/tx` broadcasts hex with a fixed 10,000,000 sat/kvB request ceiling. A rejection is HTTP 400 with the reason.

Address and scripthash routes need a script index. Without one the answer is an explicit 503, not an empty list:

```
$ curl -s http://127.0.0.1:45869/api/blocks/tip/height
101
$ curl -s http://127.0.0.1:45869/api/address/mrCDrCybB6J1vRfbwM5hemdJz73FwDBC8r/utxo | jq '.[0]'
{
  "txid": "2b0377553a272c9e56fcd932fc8d2e7b1358187b2814348e9cea7269d6eb0690",
  "vout": 0,
  "status": {
    "confirmed": true,
    "block_height": 1,
    "block_hash": "3e9c8412d0f5dc91599df01fae2e7336f52e94bac9ddaf4402240b8f2abcbb01",
    "block_time": 1793551288
  },
  "value": 5000000000
}
$ curl -s -w ' %{http_code}\n' http://127.0.0.1:45871/api/address/mrCDrCybB6J1vRfbwM5hemdJz73FwDBC8r/utxo
script index is disabled 503
```

`/api/fee-estimates` returns an empty object when the estimator has no data. That is a valid answer, not a failure:

```
$ curl -s http://127.0.0.1:45869/api/fee-estimates
{}
```

`/api/address-prefix/{prefix}` answers 503 because this node has no address index.

Chain history is paginated at 25 transactions per page. Cursors are exact lowercase txids. A malformed, uppercase, prefixed, unknown, or missing cursor restarts from the beginning; a valid cursor excludes itself and earlier entries. A lagging, rebuilding, or disabled capability returns the declared unavailable response instead of an empty success. Index lag and reorg map to 503; a storage failure maps to 500.

The backend dialect adds `/esplora/internal/mempool/txs`, `/esplora/internal/block/{hash}/txs`, `/esplora/internal/txs`, and the batched outspend POST routes. Mempool GET uses 25 transactions by default and accepts no value above 25. Each backend bulk POST accepts at most 25 entries, including duplicates. Transaction POST retains at most 16 MiB of distinct source transactions. Use the last transaction ID as the mempool cursor for the next page. An invalid or excessive limit returns 400. A source or response limit returns 503. On both Esplora namespaces, projecting transactions also returns 503 if the previous outputs need more than 16 MiB of working memory. Bulk responses stop at 16 MiB. If the full block exceeds this limit, read `/esplora/block/{hash}/txs/{start_index}` at offsets 0, 25, 50, and so on until the last page. All bulk routes share the expensive-query admission limit through response transmission.

## Listener behavior and limits

Other methods on REST paths return 404; `HEAD /rest/chaininfo.json` is 404.

Only the public Esplora surface sends CORS headers. REST and the backend Esplora surface send none. `--esplora-max-queries` limits concurrent expensive reads and defaults to 2. Shared materialization permits for full blocks and spent outputs can refuse a read with 503 under load.

Route and status details are described in [docs/rest-interface.md](https://github.com/gosuda/bitcoin-rs/blob/main/docs/rest-interface.md). Clause [API-03](https://github.com/gosuda/bitcoin-rs/blob/main/docs/contracts/external-api.md#api-03-rest-dialect) governs REST status codes, and [API-09](https://github.com/gosuda/bitcoin-rs/blob/main/docs/contracts/external-api.md#api-09-esplora-dialects) governs the two Esplora dialects. The wallet-facing projection is described in [docs/contracts/wallet-facing.md](https://github.com/gosuda/bitcoin-rs/blob/main/docs/contracts/wallet-facing.md).

Next: [ZeroMQ notifications](zmq.md) publish block and mempool events as they commit.
