# bitcoin-rs-rpc

The synchronous, Bitcoin Core-compatible JSON-RPC and REST surface of the node: method dispatch, HTTP Basic and cookie authentication, and a wallet-free method surface — every RPC that would require private key material is simply absent.

`RpcServer::bind` binds a TCP listener and `serve_with_shutdown` runs the blocking accept loop and observes a shared shutdown flag, handing each connection to a bounded worker thread under a per-connection idle timeout. Accepted sockets go through `prepare_http_socket`, which owns `TCP_NODELAY`; JSON and REST responses emit headers plus bodies through one vectored write. Each request is authenticated by `Auth`, then matched to a Core-compatible handler by `Handler::dispatch`, which reads shared node state through the dependency-injected `Context` — the boundary carrying `ChainControl` consensus-affecting operations, `PruneService`, `DerivedIndexQuery`, `NetworkHandles` (peer table, P2P service control, local services), and the live `ZmqPublisher`. Failures map to JSON-RPC error codes through `RpcError`, and Bitcoin Core-compatible REST endpoints (`rest`) are served on the same listener when enabled. RPCs that would reveal, import, create, or use private keys are not implemented and answer `method not found`, while PSBT combination and finalization remain available because they are driven by external signers without this process holding private key material.

## Capability boundary

`ContextHandles` groups the node-owned handles by capability — `chain`,
`mempool`, `indexes`, `network`, `mining` — and `Context::from_handles` is the
single composition point. RPC consumes node capabilities through these groups;
it never names a storage backend or backend engine type, and the crate exposes
no backend cargo feature (`g17_dependency_direction` proves both from
`cargo metadata`).

## Interface architecture and implementation guidance

### 1. Protocol demuxing and authentication
- **Transport Demuxing**: Private free function `classify` (`crates/rpc/src/server.rs`) is the listener directory table. `serve_connection` dispatches that table before authentication. The wallet-facing Esplora routing contract is maintained in [`WF-02`](../../docs/contracts/wallet-facing.md#wf-02-operations-a-wallet-actually-issues). The parser preserves HTTP framing while allowing valid unsupported methods to reach the demux and receive 404:
  - `GET /rest/*` → Core REST (`rest::route`).
  - `GET` or `POST` under `/api` or `/esplora` → Esplora. `classify` strips the directory prefix and passes `Surface` plus the rest; `esplora::route` / `route_post` only dispatch inside that directory. Unknown paths 404 and never become JSON-RPC. `/api` is public electrs; `/esplora` is the mempool-backend superset. Wallet broadcast is `POST /api/tx`.
  - Other `POST` → JSON-RPC. `Auth::validate_header` (`crates/rpc/src/auth.rs`) guards this path only.
  - Any other method or GET outside `/rest/`, `/api`, and `/esplora` → 404 at the demux. Unprefixed electrs paths and `HEAD`/`PUT`/`DELETE` do not enter Esplora or JSON-RPC. The request parser accepts those methods so `classify` can 404 them instead of answering JSON-RPC 400.
- **JSON-RPC Framing & Protocol Versioning**: `JsonRpcVersion` (`crates/rpc/src/server.rs`) governs wire framing:
  - Requests with `"jsonrpc": "2.0"` use JSON-RPC 2.0 (`JsonRpcVersion::V2`): success responses emit `{"jsonrpc":"2.0","result":...,"id":...}` (HTTP 200), dispatch error responses emit `{"jsonrpc":"2.0","error":...,"id":...}` (HTTP 200), and requests omitting `id` are treated as notifications returning HTTP 204 No Content. An envelope refusal (`-32600` raised while the request envelope itself is validated) answers HTTP 400 in either dialect; only the reply envelope follows how far parsing got.
  - Other requests use JSON-RPC 1.1 / legacy (`JsonRpcVersion::Legacy`): success responses emit `{"result":...,"error":null,"id":...}` (HTTP 200), error responses emit `{"result":null,"error":...,"id":...}` with Core's status mapping (`-32600` → 400, `-32601` → 404, every other code → 500), and missing `id` values default to `null`. A top-level JSON scalar is `-32700` "Top-level object parse error" at HTTP 500 with a null id.
- **JSON-RPC Batches**: `handle_decoded_json` (`crates/rpc/src/server.rs`) accepts a top-level JSON array and dispatches each entry independently via `handle_single_json`, preserving each entry's own 1.1/2.0 framing. An empty array is rejected (`InvalidRequest`, "batch must not be empty") with HTTP 500 and a legacy-envelope error body (not an array); Core 31.1 instead answers `[]` with HTTP 200. Replies assemble into a JSON array in request order; 2.0 notifications contribute no entry. A notification-only batch answers HTTP 204 with no body; otherwise the status is the maximum per-entry status. There is no per-entry count limit; the bound is the HTTP body `Content-Length <= MAX_BODY_BYTES` (16 MiB).
- **Wallet-Free Surface**: The node ships no wallet. Methods requiring private keys (funding, signing, key import/export) are not implemented and return `RpcError::MethodNotFound`. PSBT combination and finalization, descriptor utilities, and `scantxoutset` remain available because they are driven by external signers without this process holding private key material.

### 2. Deep module separation and system owners
- **Adapters vs Modules**: RPC handlers, REST routes, and Esplora projections sit at the transport Seam as pure wire Adapters translating network payloads into deep Module Interfaces (`Context`, `BlockTree`, `DerivedIndexQuery`, `applied_tip`). They leverage domain-local concurrency and storage mechanisms without leaking database locks, indexing details, or consensus logic into protocol serialization.
- **System Owners**:
  - **Routing & Demux**: `classify` in `crates/rpc/src/server.rs` owns the listener directory table; see [Transport Demuxing](#1-protocol-demuxing-and-authentication) for the routing rules.
  - **Authentication**: `Auth::validate_header` in `crates/rpc/src/auth.rs` guards JSON-RPC requests; `serve_connection` in `crates/rpc/src/server.rs` is the routing callsite. REST and Esplora remain unauthenticated.
  - **Error Codes**: JSON-RPC failures map through `RpcError` in `crates/rpc/src/error.rs`. Current mappings cover standard JSON-RPC codes (`-32700`, `-32600`..=`-32603`) and Bitcoin Core codes `-3` (invalid type), `-5` (not found), and `-8` (invalid parameter). Method-specific handlers also emit `-1` (misc), `-22` (deserialization), `-25` (verify), and `-26` (verify-rejected) where their behavior is implemented; `-27` remains a method-specific obligation when its behavior is implemented.
  - **Read Consistency & Tip Fencing**: Multi-record queries against chain state must use two-phase optimistic fencing (`capture_chain_view` / `ensure_chain_view` in `crates/rpc/src/esplora.rs`) or active-tip ancestry verification against `BlockTree` (`crates/rpc/src/rest.rs`). If a reorg occurs during execution, return `503 Service Unavailable`.
  - **Status Reads vs Live Scans**: Published-status reads (`getblockchaininfo`, `getchaintxstats`, and the typed `Context::sync_progress`) project from one `AppliedView` capture of the last complete applied publication and never acquire the node's `StableRead` transition role, so a block mid-transition cannot stall an explorer or monitoring client. Reads that must see a *mutable* chainstate as one piece (`scantxoutset`'s tip-plus-UTXO scan, `gettxoutsetinfo`, and REST `getutxos`) run inside `Context::with_stable_chainstate`, which holds that exclusion across the whole read. Mempool admission is not one of them: `sendrawtransaction` and Esplora broadcasts submit through `MempoolGateway::submit_local_transaction` under the mempool's optimistic `AdmissionFence::Stable` version fence, retrying when a transition lands mid-check rather than excluding one. That exclusion is mutable-chainstate exclusion, not status synchronization.
  - **Index Query Budgets**: Statistical and script index queries must be bounded by `QueryBudget` (`crates/index/src/runtime/query.rs`) to prevent memory exhaustion and disk query starvation.
  - **Multi-Format Rendering**: REST routes supporting multiple representations (such as `/rest/headers/...` in `crates/rpc/src/rest.rs`) implement `.json`, `.hex`, and `.bin` formats with explicit `Content-Type` headers (`application/json`, `text/plain`, `application/octet-stream`), while single-representation routes (e.g. `/rest/chaininfo.json`) remain JSON-only.

### 3. Caching and pagination rules
- **HTTP Caching (RFC 9111)**:
  - Confirmed blocks, headers, and immutable transactions: `Cache-Control: public, immutable, max-age=86400`.
  - Volatile tips, mempool, and unconfirmed transactions: `Cache-Control: no-store`.
  - REST endpoints must ignore unrecognized query parameters to maintain downstream cache efficiency.
- **Cursor Pagination**: Use immutable hash cursors (`last_seen_txid`, block hashes) rather than integer offsets for volatile datasets.

### 4. Non-blocking event notifications
- **ZMQ Framing**: ZeroMQ notifications (`ZmqPublisher` in `crates/rpc/src/zmq.rs`) emit 3-part multipart frames `[topic, body, 4-byte LE sequence]`.
- **Non-Blocking Delivery**: Socket writes must use non-blocking sends (`zmq::DONTWAIT`). Notification buffer saturation must drop messages at the high-water mark rather than stalling block validation or consensus execution.
- **Reorg Sequencing & Notification Order**: Chain-transition rollback and admission orchestration in `crates/node/src/chain_effects.rs` guarantees block disconnect events (`D`, published during rollback) are emitted before block connect events (`C`, published by `on_connect`).

### 5. Architectural guardrails
- **No Generic Middleware**: Do not introduce heavy async web framework stacks (Axum, Actix, Tower) into `RpcServer`.
- **No Speculative Traits**: Reject universal query abstractions across distinct wire protocols.
- **No URL Versioning**: Reject `/v1/`, `/v2/` URL prefixes for Bitcoin Core-compatible endpoints.

## Features

- `silent-payments`: experimental `getblocktweaks` extension, separately enabled
  at runtime with `--silent-payments`. See [usage and limits](../../docs/silent-payments.md).
- `zmq`: gates ZMQ notification methods in the JSON-RPC registry. The crate
  defines and forwards no storage-backend features (`ARCH-04`).

Part of [`bitcoin-rs`](../../README.md); see [`CONCEPTS.md`](../../CONCEPTS.md) for the
project vocabulary.
