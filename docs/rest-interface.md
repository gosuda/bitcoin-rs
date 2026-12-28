# REST interface

Enable REST with `--rest=true`, `BITCOIN_RS_REST=true`, `rest = true` in TOML or `rest=1` in Core-style `bitcoin.conf`. REST shares the JSON-RPC listener at `--rpc-bind` by default. If you set `--public-bind`, only the separate public listener serves REST ([public consumers](getting-started.md#public-consumers)). REST requests need no authentication and receive no CORS headers. JSON-RPC keeps its configured authentication. See [getting-started.md](getting-started.md#rest) for the configuration options.

The gateway registers these Core REST prefixes:

| Prefix | Formats | Notes |
| --- | --- | --- |
| `/rest/tx/{txid}` | JSON, hex, binary | Transaction lookup |
| `/rest/block/notxdetails/{hash}` | JSON, hex, binary | Block JSON uses transaction IDs |
| `/rest/block/{hash}` | JSON, hex, binary | Block JSON includes transaction details |
| `/rest/blockpart/{hash}` | Hex, binary | Exact byte range from the required `offset` and `size` query parameters; JSON returns HTTP 400 for an available range |
| `/rest/chaininfo` | JSON | Chain summary |
| `/rest/mempool/{info,contents}` | JSON | Mempool summary or contents |
| `/rest/headers/{hash}` | JSON, hex, binary | Active-chain header walk; legacy `/rest/headers/{count}/{hash}` form also accepted, with the path count taking precedence over any query count |
| `/rest/getutxos[/checkmempool]/{txid}-{vout}...` | JSON, hex, binary | URI GET and binary/hex POST UTXO lookup, at most 15 outpoints |
| `/rest/deploymentinfo[/{hash}]` | JSON | Native deployment state and script flags, declared Core activation deviations (external API contract) |
| `/rest/blockhashbyheight/{height}` | JSON, hex, binary | Block hash by height |
| `/rest/spenttxouts/{hash}` | JSON, hex, binary | Retained, certified spent outputs, unavailable/pruned data is explicit |

## UTXO POST input

`POST /rest/getutxos.bin` accepts a one-byte `checkmempool` boolean, a canonical CompactSize count and that many outpoints. Each outpoint contains a 32-byte transaction hash in consensus byte order and a little-endian `u32` output index. `POST /rest/getutxos.hex` accepts the same bytes as hex. ASCII whitespace is allowed between byte pairs. Input and response formats MUST match.

Both forms use the GET lookup and response encoding. With `checkmempool`, the response omits outputs spent in the pool. Outputs created in the pool have Core's REST height sentinel `2147483647`.

The server checks the 2048-byte limit, including hex whitespace, before it allocates or reads the body. It closes the connection on an oversized request. The decoded request may contain up to 15 outpoints. A serialized vector with zero outpoints is valid. A POST with an empty body and outpoints in the URI uses the URI form. Empty requests, JSON bodies, mixed URI and body inputs, noncanonical counts, truncation, trailing bytes and excessive counts or sizes return HTTP 400. Other REST resources accept GET only.

Bitcoin-rs decodes the POST body directly. Core 31.1 `src/rest.cpp` serializes the incoming string into a DataStream. The length prefix shifts the boolean, count and outpoints. The process test compares complete response bytes against same-tip Core GET and independent wire fixtures. It also checks the Core POST discrepancy. Bitcoin-rs rejects malformed hex, JSON and trailing input rather than reproducing Core's permissive handling.

## Coherent views

The `json` arm of `route_block`, headers, chaininfo and deploymentinfo without an explicit hash use the applied tip (`ChainHandles::applied_view`, one `TipSnapshot` load). `/rest/tx/<hash>.hex` also captures this view through `getrawtransaction`. `/rest/blockpart` reads the requested block directly.

For confirmed coins, `route_getutxos` holds the chain transition lock while reading the tip and coins. `/rest/getutxos/checkmempool` checks the chain generation before and after the mixed read. If the generation is odd at entry or changes during the read, the gateway returns HTTP 503. Retry for a fresh view. Both forms release their locks before rendering. `/rest/mempool/*` reads the pool under its read lock without checking the chain generation.

`/rest/tx` checks the mempool first. With `--txindex=false`, the lookup stops there: HTTP 404 can mean the transaction is confirmed but not indexed. With `TxLookup` enabled, an index miss also returns HTTP 404. An index error, including `Retry` or `Unavailable`, returns HTTP 500, not HTTP 503.

Full-block `/rest/block`, `/rest/blockpart`, `/rest/spenttxouts` and detailed `getblock` requests share a limit of two concurrent materializations. When both slots are busy, the gateway returns HTTP 503. Retry after a short delay. The server also bounds request bodies, header counts and response assembly.

Spent outputs use the bounded chainstate undo query. Uncertified or pruned undo returns HTTP 404. A transient body read failure returns HTTP 503. Corrupt undo never produces fabricated rows. The reader reconstructs input order from the verified body and net undo. It resolves same-block spends from earlier transactions in the body. BIP30 overwrites remove coins on disconnect instead of restoring them, so the replaced coins do not appear in input rows. After I/O the reader rechecks the full durable receipt and retention lease. See the [external API contract](contracts/external-api.md#retained-block-inputs) for stale-history limits, query budgets and backend copy bounds. `/rest/block` omits undo fees and prevouts.

`/rest/blockpart` requires both `offset` and `size` query parameters and returns exactly the bytes `offset .. offset+size` of the stored block in binary or hex. Missing or non-numeric bounds, a zero size, and a range that overflows or extends past the end of the block return HTTP 400; a valid range on an unknown hash returns HTTP 404. The server checks the block and byte range before rejecting JSON output. A missing or pruned block therefore returns HTTP 404 even with the `.json` suffix. `/rest/block` does not take these parameters and always returns the full block.

Header `count` defaults to 5 and MUST be in the inclusive range 1-2000. Negative, non-numeric, overflowing and out-of-range values return HTTP 400 with Core's invalid-count message. The server ignores unknown query parameters. The walk starts at the requested active-chain hash and stops at the requested count or the captured tip, whichever comes first. An unknown well-formed hash, a side branch, an orphan or a header above that tip returns HTTP 200 with an empty JSON array or an empty hex or binary body. This answer means the hash is outside the captured active chain, not that a capability is unavailable. The deprecated legacy path form `/rest/headers/{count}/{hash}` (for example `/rest/headers/1/{hash}.json`) is also accepted with the same 1 to 2000 bounds. A path count takes precedence over a `count` query parameter when both are present. The canonical `/rest/headers/{hash}` form with the `count` query parameter remains the documented form.

REST does not change the reported `getnetworkinfo` version. For the unmodified `bip300301_enforcer`, pass `--bitcoin-core-skip-version-check`. The enforcer can discover the `pubsequence` ZMQ endpoint through `getzmqnotifications` without an external publisher or an explicit `--node-zmq-addr-sequence`. This topic reports block connections (`C`) and disconnections (`D`). Mempool admissions (`A`) and removals (`R`) include the txid and mempool sequence. A mined transaction emits no `R` because the block's `C` event covers it.

REST is off by default. A disabled gateway and an unknown REST route both return HTTP 404. Probe `/rest/chaininfo.json` to distinguish them. On routes that parse a hash, height or outpoint before selecting a format, a missing extension returns HTTP 404. An unknown extension stays in the parameter and returns HTTP 400. `/rest/chaininfo` and `/rest/deploymentinfo` return HTTP 404 for a non-JSON format. A well-formed but unknown hash on `/rest/deploymentinfo/<hash>.json` returns HTTP 400 (`Block not found`). `/rest/mempool` checks for `info` or `contents` first, so an unknown resource returns HTTP 400. Malformed hashes and invalid header counts also return HTTP 400.

See [docs/contracts/external-api.md](contracts/external-api.md) for the API manifest contract and precedence rule, and [rpc-reference.md](rpc-reference.md) for the generated route status table.
