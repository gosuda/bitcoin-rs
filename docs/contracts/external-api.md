# External API contract

`API-01`–`API-40` govern RPC, REST, Esplora and ZMQ under the
[contracts precedence rule](README.md). The clauses below own each behavior.
[Verification boundaries](#verification-boundaries) distinguish current coverage from unverified comparisons.

The opt-in BIP352 `getblocktweaks` extension reads an index row for one applied block. The index worker uses retained inputs for historical backfill. The RPC does not read block bodies or undo records on demand.
The [service documentation](../silent-payments.md) specifies the index, RPC results, coverage limits, and evidence. Complete scanning and wallet interoperability remain unverified.

## Clauses

### `API-01`: Single manifest owner

- `REGISTRY` in `crates/wire/src/registry.rs` is the single source of truth for RPC, REST and ZMQ. Each row binds one dispatch arm to one compatibility claim.
- `MANIFEST` in `crates/wire/src/manifest.rs` projects those rows.
- A JSON-RPC method answers only when a non-`Unimplemented` row carries its name.
- No second route inventory exists.
- Each `Entry` carries `name`, `kind` (`Rpc`, `Rest`, `Zmq`), `status`, `feature`, `core_version`, `notes`, and `since`.
- The contract also requires each `Entry` to carry required capabilities, error behavior, consistency class, resource budget, and evidence scenario. The current `Entry` lacks these five fields. Its `Row` in `crates/wire/src/registry.rs` adds only an optional dispatch handler, execution class, and optional argument names.
- `Status` is `Supported`, `Deviation`, `Implemented (unverified)`, `Extension`, `Disabled`, or `Unimplemented`.
- `[reference].differential_harness` in `crates/wire/core-compat.toml` gates `Supported`.
- Compatibility class, runtime readiness, and observed proof stay separate facts.
- Unsupported Core surfaces stay `Unimplemented` and answer `RpcError::MethodNotFound` (`-32601`).
- No wallet-only RPC is a disguised successful no-op.
- The ignored `manifest_coverage::regenerate_reference` test generates `docs/rpc-reference.md` from the registry. Maintainers MUST NOT edit that file by hand.
- `crates/wire/tests.rs` enforces set equality between registry and live dispatch in both directions.
- The test regenerates the reference (`REGEN_RPC_REFERENCE=1 cargo test -p bitcoin-rs-wire --test suite manifest_coverage::regenerate_reference -- --ignored`).

### `API-02`: JSON-RPC mechanics and the wallet-free surface

- Core 31.1 is the reference for parameter types, coercion, named and positional forms, envelopes, notifications, authentication, and error ordering. The registry records deviations and extensions.
- `handle_single_json` treats omitted `params`, `null`, `{}`, and `[]` as no arguments for every method.
- `bind_named_params` in `crates/wire/src/handlers.rs` uses names from the registry or the handler. It fills positional gaps with `null` and accepts an `args` array as a positional prefix. Duplicate names, unknown names, and collisions with the prefix return `-8`.
- For nonempty name lists, the binder ignores a non-array `args` value, as Core does. Methods without a name map can reject nonempty objects with `-32602`.
- `savemempool` and `importmempool` declare an empty name list (`[]`). They accept `{"args":[]}` as no arguments. A non-array `args` value, including `{"args":null}`, returns `-3` before either operation runs. A nonempty positional array or `args` array returns `-1`. Named paths, filenames, and options return `-8`.
- The server validates the envelope before dispatch (`crates/wire/src/server.rs::handle_single_json`, mirroring `src/rpc/request.cpp`).
- A non-null `jsonrpc` field MUST be a string `"1.0"` (accepted legacy) or `"2.0"`.
- `params` MUST be an array, object, or `null`.
- `method` MUST be present and MUST be a string.
- An explicit-null `method` returns "Missing method", not "Method must be a string".
- An absent or explicit-null `jsonrpc` field selects the legacy dialect.
- Violations return `-32600` with Core's exact message, and the method never runs.
- A top-level non-object or non-array returns `-32700` ("Top-level object parse error", `src/httprpc.cpp` final `else`).
- HTTP status follows Core (`src/httprpc.cpp`).
- An envelope refusal returns `-32600` at HTTP 400 for any claimed dialect.
- A rejected `jsonrpc` field falls back to the legacy envelope.
- A `method` or `params` refusal after a clean `"2.0"` keeps the v2 envelope.
- On dispatch errors, the legacy dialect answers HTTP error status (`-32600`->400, `-32601`->404, else 500).
- The v2 dialect answers dispatch errors in HTTP 200.
- A batch with replies answers 200 with per-member errors.
- An empty batch answers 200 `[]`.
- An all-notification batch answers 204 with no body.
- A batch drops a v2 notification member with a refused envelope, matching Core's `IsNotification` gate.
- The same object sent alone reports its refusal.
- Failures map through `RpcError` (`crates/wire/src/error.rs`): `-32700`, `-32600`..=`-32603`, plus Core `-1`, `-3`, `-5`, `-8`, `-9`, `-10`, `-22`, `-23`, `-24`, `-25`, `-26`, `-32`, and `-34`.
- Excess positional or `args`-prefix arguments return Core `-1` (`RpcError::Misc`), matching Core `RPCHelpMan::IsValidNumArgs` -> `HelpResult` -> `RPC_MISC_ERROR`.
- `createrawtransaction` consumes only `inputs`, `outputs`, `locktime`, and `replaceable`.
- The version stays 2.
- Omitted or null `replaceable` defaults to false; an explicit boolean MUST return `-32` unless the operator enables `--deprecatedrpc=bip125` or `-deprecatedrpc=bip125` (Bitcoin Core #35433).
- A named `version` is unknown (`-8`).
- A fifth positional or `args`-prefix entry (including null) returns `-1`.
- Duplicate, collision, and unknown-name validation precedes this arity check.
- The registry declares the deviation.
- Amounts are integer satoshis internally.
- Adapters render exact BTC / sat-per-vB.
- Shared transaction JSON reads raw version bits as unsigned 32-bit integers.
- Shared transaction JSON reads raw output amounts as signed 64-bit integers.
- `decoderawtransaction`, verbose `getrawtransaction`, and verbose block entries share that owner.
- `coinbase_tx.version` uses the unsigned conversion.
- Block header versions stay signed.
- Raw chain times appear only for positive confirmations.
- Native tx version is the unsigned wire value.
- Relative-lock rules compare unsigned values.
- Stored bytes remain unchanged.
- Missing contextual facts degrade a single input to its raw outpoint with one warning. Budget exhaustion and cancellation return errors.
- The node ships no wallet and holds no private keys.
- Key reveal, import, create, and use methods return `MethodNotFound`.
- Key-free `getdescriptorinfo`, `deriveaddresses`, `decodescript`, `scantxoutset`, `combinepsbt`, and `finalizepsbt` remain supported.
- `scantxoutset` is a bounded cancellable domain query, not wallet access.
- `getnodeaddresses` combines live peers and added nodes. It removes duplicate socket addresses and returns Core-format address objects.
- Verbose `getrawtransaction` uses the shared `tx_render::transaction_json` projection.
- Unsigned versions remain preserved across mempool, explicit-block, and txindex lookups.
- Inactive explicit blocks report zero confirmations and omit times.
- Mempool replies omit chain fields.
- Numeric verbosity 2 adds certified fees and input prevouts.
- Verbosity 1 or boolean true keeps the ordinary projection.
- Core script JSON has one projection owner in `tx_render.rs`.
- The owner formats decimal short pushes, malformed-instruction markers, checksummed inferred descriptors, and optional address or hex.
- Inputs alone decode defined sighash suffixes.
- Esplora keeps its separate opcode and push spelling.
- `decodescript` uses the native parser and script-validity predicates.
- Wrapper eligibility follows Core 31.1; P2WSH inference receives only its redeem script with no key provider.
- Parsed Miniscript enforces Core sanity checks, including sane unsatisfiable scripts.
- No second parser or signing state exists.
- `decodescript` accepts positional and named `hexstring`.
- Declared deviations include compact usage text for missing or extra arguments.
- Direct-call hex input has a limit equal to the 16 MiB HTTP body budget.
- Address-descriptor fallback applies when complex Miniscript carries an invalid-curve key rejected by the parser.
- Core infers `wsh(...)` in that case; the fallback keeps the same script, addresses, and wrappers.
- Bare P2PK/multisig keeps Core syntactic key handling.
- This is an input and work limit, not a response-size limit.
- Pinned matrix: `overhaul_process_harness::script_decode_cases` (classes, encodings, wrappers, checksums, params, networks, shared projections).
- `gettxoutproof` without `blockhash` finds the block from the UTXO set. It reads and decodes at most one `CoinStore` record per requested txid in ascending txid order, checks the request latch before each txid, and answers from the first txid with a live output below `MAX_OUTPUTS_PER_BLOCK`. Within that record, it uses the lowest qualifying vout.
- Missing block data answers Core `-1` (`Block not available (pruned data)` on a pruned node, `Block not available (not fully downloaded)` otherwise); a body that does not decode answers Core `-32603` (`Can't read block from disk`); an empty txid list answers Core `-8`, a duplicated txid answers Core `-8` naming the raw input, and a non-string `blockhash` answers a Core `-3` type error.
- With no unspent coin, it consults the txindex about the first txid only.
- With neither source, it answers Core `-5` (`Transaction not yet in block`) and reads no block body.
- A resolved block that does not hold every txid answers Core `-5` (`Not all transactions found in specified or retrieved block`).
- With `blockhash`, it reads only that block.
- Both forms take the request latch and poll it. Neither holds a blocking-quota slot (`API-34`).
- The registry declares `Interruptible`.
- `gettxout` and `gettxoutproof` answer Core `-32603` when the coin store cannot read or decode a coin row. They never answer `null` for that coin and never fall back to the txindex. With `include_mempool` enabled (the default), `gettxout` waits for the chain transition and returns `-1` (`chain generation is odd; retry`) if the generation is still odd or changes during the read; callers can safely retry the same request.

#### Authenticated management methods

These methods use the RPC credentials in `API-08`. The registry marks `getblocktweaks` as an `Extension` and the other methods below as `Deviation`.

- `logging` returns this process's category flags. Optional `include` and `exclude` arrays contain category names. The node validates both lists before changing any flags. An unknown category returns `-8`. Exclusions take precedence. The categories are a subset of Core's, and changes do not survive a restart.
- `addnode` accepts `node`, `command`, and optional `v2transport`. For `add` and `onetry`, omission or `null` uses node policy. `false` selects v1. `true` tries v2 with v1 fallback unless policy requires v2. A request for disabled v2 or for v1 under a v2-only policy returns `-8`. `remove` checks the same policy but does not dial.
- `addconnection` accepts `address`, `connection_type`, and required `v2transport`, in positional or named form. It refuses with `-1` on a non-regtest chain before resolution or dialing. The node trims `connection_type`. Valid values are `outbound-full-relay`, `block-relay-only`, `addr-fetch`, and `feeler`. A request for disabled v2 transport returns `-8`. A full per-type slot, a full total outbound limit, or a full outbound queue returns `-34`. Success returns `{address, connection_type}` with the trimmed type. If the network is inactive, a successful call queues no dial. If the network is active, the node checks the limits before it queues a dial. It counts each automatic outbound dial, including probes, once from dispatch through the session. It counts each explicit reservation once and excludes manual sessions. Probes and address fetches count only toward the total outbound limit, not the full-relay or block-relay limit. On success with the network active, the node queues one dial. It creates no pin. It uses the production network, ban, and queue admission of `addnode onetry`. See `P2P-12` in [p2p-wire.md](p2p-wire.md).
- `getblockfrompeer` takes `blockhash` and `peer_id`. It requests a missing body on the current header chain ahead of the connected tip from the specified, fully connected witness peer. It cannot fetch side branches or recover pruned blocks. In prune mode it refuses requests above the applied tip. The result `{}` means the peer's outbound queue accepted the request. It does not confirm receipt or validation.
- `getblocktweaks` takes one `block` height or hash. It requires the `silent-payments` build feature and `--silent-payments`. It refuses requests during initial download or if the index tip differs from the applied tip in height or hash. A query-budget refusal returns the distinct retryable `query budget exhausted; retry` reason rather than the tip-lag reason. Before returning the row, it checks the applied tip and recovery state again.
- `savemempool` and `importmempool` take no arguments. Both use only `<data-dir>/mempool-snapshot.dat`. The caller cannot select a server path. This is a [native snapshot](mempool-policy.md#restart-snapshots), not Core's `mempool.dat`.
- Each call uses one blocking slot (`API-34`). `MempoolSnapshots` in `crates/node/src/lifecycle/snapshots.rs` permits only one save or import at a time. A concurrent operation returns `-1`. With persistence disabled, both methods return `-32603`.
- `savemempool` returns only `{"filename":"mempool-snapshot.dat"}`. `importmempool` returns `candidates`, `imported`, `skipped`, `limited`, and `timed_out`. A missing import file returns `-5`. Snapshot I/O errors return `-1` without the server path.

The handlers in `crates/wire/src/handlers/` parse the parameters and format the replies. `logging_rejects_malformed_lists_without_applying_a_valid_prefix`, `addnode_rejects_disallowed_transports_before_mutation`, and `schedules_only_the_named_peer_and_reports_a_failed_send` cover the control requests. `moved_tip_and_recovery_after_index_read_refuse_publication` covers the index read. `snapshot_rpcs_reject_paths_and_options_before_checking_availability` and `snapshot_failures_never_disclose_operator_paths` cover the file boundary.

#### Retained block inputs

- `getblock` verbosity 2/3, `getrawtransaction` verbosity 2 and `/rest/spenttxouts` share one read-only `BlockUndoSource` (defined in `crates/consensus/src/undo.rs`, re-exported by `bitcoin_rs_storage::utxo::contract`) and implemented by `bitcoin_rs_chain::Chainstate` in `crates/chain/src/block_spends.rs`.
- RPC captures one `AppliedView` for confirmations/next-block linkage and passes its hash.
- A moved applied hash, durable receipt (including archive-only commits), or expired retention lease refuses the response.
- An in-flight prune reservation provisional error requires consumers to wait and retry instead of rebuilding.
- No new availability store or generation counter exists.
- Successful undo is complete and input-ordered.
- Same-block inputs come from earlier transactions in the authenticated body.
- External inputs come from native net undo.
- BIP30 overwritten outputs are undo removes, not restores; disconnect drops them without recovering the replaced coin, as Bitcoin Core.
- The implementation uses no present-day UTXO lookup and no invented coin.
- The native version-1 undo format is unchanged.
- A retained body with uncertified or pruned undo MAY omit fee and prevout fields in `getblock` and `getrawtransaction`.
- REST reports undo unavailable in that case.
- Missing or unreadable expected undo is a typed error, never an empty success.
- A missing body under a granted lease is `HistoryUnavailable::Missing` and transient (REST 503).
- Pruned bodies and undo stay unavailable.
- Genesis has one empty spent-output row without an undo record.
- `getblock` still requires its real retained body for genesis.
- A missing block body answers Core `-1` from `getblock` at every verbosity and from `getblockstats`: `Block not available (pruned data)` on a pruned node and `Block not available (not fully downloaded)` otherwise.
- REST binary and hex formats encode a CompactSize transaction count, then per-input counts, then ordinary serialized TxOuts.
- The disk undo encoding is never exposed.
- JSON rows carry value and scriptPubKey.
- Verbosity 3 adds generated and height to per-input prevouts.
- Verbosity 2 gains fees without prevouts.
- Coinbase fee and prevout fields stay omitted.
- Transaction JSON uses the shared wire projection (unsigned high-bit versions).
- Stale headers omit the successor hash of the competing branch, matching Core.
- `getrawtransaction` verbosity 2 pairs the requested transaction with its block row for explicit-block or txindex lookups (fees plus prevouts).
- Mempool and coinbase replies omit both fees and prevouts.
- Explicit-block `getrawtransaction` verbosity 2 authenticates the whole block and input view before selecting the transaction, including a requested coinbase.
- An expected missing or corrupt undo therefore fails that coinbase lookup as well.
- Verbosity 1 or boolean true and implicit txindex coinbase lookups do not require undo.
- This conservative availability deviation from Core's coinbase shortcut keeps the certified reader authoritative.
- Declared deviation: after a later branch receipt replaces the retained undo extent, older stale rows lack current certification.
- Those older stale rows omit undo fields even if raw rows remain.
- Snapshot history is unavailable until its archive receipt certifies it.
- Transient absence and explicit resource limits can return retry responses, unlike Core.
- `/rest/block` keeps its separate projection without undo fields.
- Full block REST rendering, spent outputs, detailed `getblock`, and verbosity-2 block reads share two materialization permits.
- Body copies are bounded to 4,000,000 bytes.
- Undo copies are bounded to 64 MiB.
- Undo counts are bounded by the authenticated block and remaining record bytes.
- Script lengths MUST fit the record before allocation.
- Spent-input rows derive from that block.
- Each spent script is copied once from the bounded body or undo.
- These bounds cover input materialization only, not heap or JSON expansion.
- Format-specific budgets belong to the renderer, not `BlockUndoSource`.
- Certification shares a 4,096-parent-hop budget reusing the trusted height index.
- Retained-body witness checks reuse the bounded deployment query.
- An off-header-chain BIP9 read captures at most 2,000,000 ancestor IDs (at most 8 MB).
- Both budget failures are explicit resource limits, not throughput claims.
- A txindex hit for non-coinbase verbosity-2 still decodes the complete body plus retained undo.
- It then searches the block for its row under the shared render permit.
- No measurement claim is established here.
- Storage boundaries provide bounded reads with safe unsupported defaults, never an unbounded fallback.
- These include RocksDB pinned values and bounded read guards before the owned copy.
- Backend pages, caches, and decompression remain outside the copy bound.
- Block reads bound locator and frame length before allocation.
- Custom stores MUST implement the bounded reads before serving this capability.

#### Block database verification

- One owner verifies: `chainstate::verify::verify_recent_blocks` serves both the `verifychain` RPC (through node-owned chain control) and the startup check.
- The walk follows parent links back from the applied tip, excluding genesis.
- Defaults are level 3 and six blocks.
- Nonpositive depth means every block above genesis.
- Larger depths clip to the applied height.
- Both parameters are Core signed 32-bit values.
- Absent or null means default.
- A non-number is a type error.
- An out-of-range number is out of range.
- Levels clamp to 0–4.
- Every requested body is read and decoded, including level 0, and its header MUST hash to the named block.
- Levels 1–4 additionally check header proof of work.
- Corrupt, malformed, truncated, mismatched, invalid-work, or failed-Merkle inputs return `false`.
- Level 1 reuses consensus context-free body checks: coinbase placement and scriptSig bounds, nonempty inputs and outputs, money ranges, null or duplicate inputs.
- It also checks the 1,000,000-byte stripped limit and aggregate legacy sigop cost.
- Failure returns `false` even with valid header, PoW, and Merkle root.
- RPC keeps no copy of those rules.
- Core `CheckBlock` (`src/validation.cpp`) excludes witness commitments, full witness weight, finality, and UTXO or script execution.
- Level 1 also excludes those checks: a witness-only mutation still passes.
- The walk retains only the current block.
- Level 2 additionally reads and decodes each undo record against its block.
- The copy bound covers serialized block size, input and output counts, spendable-script limit, and codec overhead.
- The separate 64 MiB consumer-query budget does not limit verification.
- Levels 3–4 run the level-2 checks without disconnect and reconnect replay.
- A history lease pins the window against concurrent pruning and is released at the end.
- History this node never kept or intentionally no longer keeps ends the walk as skipped once held blocks pass.
- This includes history below executed prune lines, in-flight claims, history below assumed-valid snapshot bases, bodyless stores, and withdrawn pins.
- Shutdown skips instead of failing.
- The answer is `true` only when every window block was checked and passed.
- Damaged blocks, damaged undo records, and windows reaching unheld history (pruned, snapshot-only, unreadable, missing bodies) answer `false`.
- Upstream `-1` for unavailable data stays out; one owner keeps the boolean mapping.
- Cancellation and recovery closure return `-1` errors, distinct from that boolean.
- A triggered latch answers `-1` (`Block verification interrupted`).
- Chainstate closed for recovery answers `-1` (`Chainstate is unavailable for verification`), including mid-walk, final-read, and empty-window closures.
- Boundary poll order is cancellation, recovery closure, shutdown, then history pin.
- Mid-walk shutdown still skips to `false`.
- No requested block is silently passed.
- The walk holds no tree or chain-transition guard during body reads (applied ancestor bodies and undo records are immutable).
- A request arriving after its handler stopped reports `-1` before touching state.
- The same latch is polled at every progress boundary and before success.
- Closed-for-recovery is fail-closed at the same boundaries, including the empty window.
- The existing blocking-call budget applies.
- This is a read-only integrity check: it never changes the UTXO set, rewrites bodies, repairs storage, or advances a durable root.
- Startup verifies the last six applied blocks one level stronger than any RPC level.
- Startup adds header-body binding including the witness commitment, and refuses to open on damage, naming the block.
- Verification repairs nothing.
- Signet challenge validation and level-3/4 disconnect and reconnect verification remain outside `verifychain`.
- `Deviation` stays in the registry for those omissions.
- Excess arguments return Core `-1`.

#### Native deployment reporting

- `getdeploymentinfo` and `/rest/deploymentinfo` share one typed projection of `chain::deployment_statuses` and consensus `verify_flags`.
- The default hash is captured from one applied publication.
- Explicit hashes select any known header ancestry, including side branches and headers without bodies.
- `active` describes enforcement for the next block.
- BIP9 `status`, `since`, and signalling describe the queried block.
- `status_next` describes its successor.
- Script flags describe the queried block.
- With the regtest `bip360-p2mr-v0.13.0-pqsig` rule profile, `script_flags` also lists `P2MR` and `P2MR_PQSIG` in sorted position. These are bitcoin-rs names; Bitcoin Core has no such flags. The `deployments` object does not change.
- With the default rule profile, the response does not change.
- Unavailable optional fields are omitted, never rendered null.
- Header-chain lookups reuse the height index.
- An off-header-chain BIP9 query captures at most 2,000,000 ancestor IDs once (at most 8 MB).
- The query then uses direct lookup with the existing state machine and cache.
- Larger side histories return RPC `-1` / REST 503.
- This is a work bound, not a performance claim.
- Declared Core deviation, not a consensus change: native CSV and Segwit use historical BIP9 on mainnet/testnet3.
- Native Taproot uses a fixed height.
- `testdummy` is not configured.
- Regtest activation heights are the Core 31.1 regtest defaults ([FLG-02](validation-default.md#flg-02-regtest-activation-heights)).
- Segwit on testnet4 and signet reports height 0. Core 31.1 reports height 1.
- Script flags are the block validation flags of [FLG-01](validation-default.md#flg-01-bitcoin-core-311-block-script-flags).
- Full deployment parity remains open.
- Unknown RPC hashes return `-5`.
- Malformed hashes return `-8`.
- REST keeps its JSON-only format with 400 for malformed or unknown hashes.
- Excess arguments return Core `-1` without full Core help text.
- Envelope proof: `crates/wire/src/server.rs` envelope and batch tests plus `crates/wire/tests.rs` legacy-envelope pin.
- Pinned Core sources: `src/rpc/request.cpp`, `src/httprpc.cpp` (rules read from pinned source, no Core binary run).

### `API-03`: REST dialect

- REST keeps its own HTTP semantics in `crates/wire/src/rest.rs` (status codes, content types, empty bodies, not-found).
- No generic JSON-RPC error handler spans the dialects.
- Formats are `json` (`application/json`), `hex` (`text/plain`), and `bin` (`application/octet-stream`).
- A disabled gateway or unknown path returns 404.
- While a consensus quarantine is set, an enabled gateway answers every request with the `API-39` refusal.
- Malformed parameters return 400.
- Unknown hashes are handled per route: headers return an empty 200, spent outputs return 404, and deployment queries return 400.
- `/rest/getutxos` GET URI input and POST binary or hex input share one authoritative UTXO and mempool lookup.
- POST reads a bool plus canonical CompactSize outpoint vector directly, limited to 15 outpoints and a 2048-byte wire body before allocation.
- JSON bodies, mixed input sources, malformed or trailing data, and oversized requests fail with HTTP 400.
- Empty serialized vectors are valid; URI requests still require outpoints.
- Plain coin reads capture tip and coins under the stable chain read role.
- A coin store read or decode error returns HTTP 500 for `/rest/getutxos`, never a bitmap miss.
- Mixed reads retain one pool view and reject a changed or odd chain generation.
- Rendering happens after guards are dropped.
- Pool-created outputs use Core REST `MEMPOOL_HEIGHT` (2147483647).
- The canonical POST decoder intentionally corrects Core 31.1's string-length-prefix bug.
- The registry retains `Deviation`.
- Independent wire fixtures plus same-tip Core GET establish the intended bytes.
- Core POST's measured different answer is an explicit known gap.

### `API-04`: ZMQ notification contract

- `crates/wire/src/zmq.rs` owns declared Core topics `hashblock`, `hashtx`, `rawblock`, `rawtx`, and `sequence`.
- It preserves Core byte order, sequence counters, and connect, disconnect, and mempool ordering.
- The `sequence` body frame is reversed txid (32 bytes) + label byte (1) + little-endian sequence (8): 41 bytes total.
- `BlockInclusion` emits no `R` frame; every other removal reason does.
- The implementation emits one event per change, in commit order (`MPL-03`).
- Delivery is bounded and optional.
- Queue overflow records a sticky gap plus reconcile signal instead of growing memory.
- High-water marks stay per endpoint (`DEFAULT_ZMQ_HWM = 1_000`).
- A `rawblock` endpoint without an explicit `hwm` uses a 16-message cap.
  This is a 64 MiB queue budget divided by `MAX_BLOCK_SERIALIZED_SIZE` (4_000_000 bytes).
  An explicit `hwm` overrides this cap.
- Canonical estimator and relay accounting is never dropped (`MPL-04`).

### `API-05`: Solo-mining generate path

- Owner: `MiningControl::generate` (`crates/wire/src/mining/control.rs`) via `MiningCoordinator::generate` (`crates/node/src/mining.rs`), with fresh assembly in `MiningService`.
- Each block is a fresh candidate (no GBT cache).
- `generateblock` validates the unsolved block first (`API-30`).
- Both generate paths solve and then either submit through the chainstate owner or dry-validate through `Chainstate::validate_block` (`ARCH-07`).
- Persistence and tip advancement are conditional on `submit`.
- Each submitted block is a separate commit: an error after *N* successes leaves those *N* blocks durable.
- Callers retry after reading the applied tip.
- `nblocks` is uncapped; the result vector grows one block at a time.
- `generatetoaddress` accepts only a network-valid address, uses mempool package selection, collects fees, and always submits.
- `generateblock` accepts an address or descriptor (`require_checksum = false`; a supplied checksum is verified).
- Ranged and multipath descriptors are refused (`API-31`).
- The transactions array is required (explicit `[]` is coinbase-only).
- Listed order is kept; listed fees are not added to the coinbase.
- A 64-character hex string is a mempool txid.
- Decoded raw transactions are included without mempool admission.
- Raw-tx sigop costs use copied applied-chain prevouts plus earlier listed-transaction outputs with candidate witness activation.
- These costs are captured under the chain read fence and computed after lock release.
- Missing inputs still pass to authoritative validation.
- Extra positional arguments are rejected.
- Output parse errors are `API-29`; pre-nonce consensus failures are `API-30`.

### `API-06`: `getnetworkhashps` snapshot and invalid-height behavior

- Owner: `network_hash_ps` in `crates/wire/src/mining/network_hashps.rs`.
- The node coordinator supplies only the locked block tree and one applied-tip snapshot.
- Height checks and the hash-rate walk use that snapshot plus locked tree, never a second tip load.
- The window is Core's parent walk (`lookup` parent pointers from the resolved start, min/max header time, `chainwork` delta).
- Heights are not re-resolved through `node_at_height_from`.
- `nblocks` (`lookup`) MUST be positive or `-1` (since last retarget), else Core `-8` (`Invalid nblocks. Must be a positive number or -1.`).
- `height` MUST be `-1` (snapshot tip) or an existing applied-chain height on that snapshot.
- Below `-1`, above the tip, or in-range-but-unwalkable heights return Core `-8` (`Block does not exist at specified height`), not a zero rate.
- An empty chain with `height == -1` estimates `0.0`.
- `getmininginfo`'s `networkhashps` is best-effort from the tip and skips this error path.

### `API-07`: RPC fixture reference provenance

- Owner: the corpus loader in `crates/wire/tests.rs` owns `core_version` and `core_binary_sha256` pins and their validation.
- Every fixture records the version and exact binary digest of its capture.
- Missing, empty, or mismatched values fail loading before replay.
- The pins describe the released Core node used for recorded responses.
- They are separate from the `bitcoinkernel` oracle and the `MANIFEST` family (`API-01`).
- Reference refreshes MUST update constants and affected fixtures together.
- The loader only checks that `provenance.evidence` is non-empty; it does not retrieve or authenticate it.
- `core_parity` replays recorded responses against bitcoin-rs without executing or hashing a local `bitcoind`.
- Fixture metadata does not attest source commit or build config.
- Process-binary verification and missing identities remain open under #625 and #626.

### `API-08`: Bounded public exposure

- Administrative RPC stays private and authenticated by default.
- Public read and broadcast exposure, allowed hosts and origins, and rate and concurrency limits are independently configured.
- A JSON-RPC batch accepts at most 1,000 elements.
- A larger batch is refused with `-32600` (`Batch size limit exceeded`) before any member runs.
- The element cap supplements the 16 MiB body limit, which alone would admit about 490,000 minimal members.
- `gettxoutsetinfo` holds one bounded blocking-quota slot (`API-34`) and one shared UTXO-wide scan reservation, the same reservation `scantxoutset` uses.
- A second call is refused with `-8` (`a UTXO-wide scan is already running`), and a running `scantxoutset` also refuses it with `-8`.
- The walk holds the UTXO stable-view read guard for its whole duration, so block commits wait for it.
- The single reservation and blocking quota bound that wait to one caller per dispatcher.
- The request latch and the reservation's abort flag interrupt it with `-1`, checked every 256 coins in each walk.
- `scantxoutset status` reports progress 0 during that walk because only a `scantxoutset` start advances progress, and `scantxoutset abort` stops it.
- Request bodies, batch size, response assembly, scan rows, in-flight work, and long-poll clients are bounded.
- A public explorer read cannot consume the CPU or memory quota needed to validate new blocks.
- Proof: `server::tests::listeners::disabled_esplora_answers_public_reads_with_not_found` checks the read toggle. `server::tests::listeners::disabled_broadcast_answers_public_post_with_not_found` checks the broadcast toggle on public and backend posts and the CORS headers on the refusal. `server::tests::listeners::public_host_allowlist_refuses_unknown_hosts`, `server::tests::listeners::public_host_allowlist_matches_ipv6_literals_exactly`, and `server::tests::listeners::duplicate_host_headers_are_rejected` check the host allowlist. `server::tests::listeners::public_origin_allowlist_echoes_only_matches` and `server::tests::listeners::shared_listener_applies_origin_allowlist_to_public_routes` check the origin allowlist on split and shared listeners. `config::tests::public_allowlist_entries_must_not_be_blank` and `config::tests::public_allowlist_blank_env_is_rejected` check blank allowlist rejection.

### `API-09`: Esplora dialects

- `/api` exposes the public Esplora (electrs) contract; `/esplora` is the versioned mempool-backend superset.
- Both project the same node and index state; neither is a separate mode or database and no electrs proxy exists.
- `/api` is closed: requests inside it never fall through to JSON-RPC.
- Unprefixed electrs paths return 404 so JSON-RPC keeps `/`.
- `/api/v1` belongs to the external mempool application's own API, not this node.
- The backend dialect additionally requires `GET /internal/mempool/txs`, `GET /internal/block/{hash}/txs`, `POST /internal/txs`, `POST /internal/mempool/txs`, batched outspends `POST /internal/txs/outspends/by-txid` and `by-outpoint`, and address summaries.
- Only declared backend routes exist; each route is marked as such.
- Backend mempool GET returns at most 25 transactions and uses 25 when `max_txs` is absent.
- An invalid `max_txs` or a value above 25 returns 400; a cursor selects the next page.
- Each backend bulk POST accepts at most 25 entries, including duplicate entries, and returns 400 above that limit.
- Backend transaction POST returns 503 when the serialized size of the distinct source transactions exceeds 16 MiB.
- Esplora transaction projections return 503 when their previous-output slots and scripts exceed 16 MiB.
- Backend bulk response assembly stops at 16 MiB and returns 503 without sending a partial JSON array.
- Backend bulk routes hold node-wide expensive-query admission through the HTTP response write.
- `GET /esplora/block-template` keeps unauthenticated backend access and uses the same admission before template assembly.
- Template requests retain their slot until the response write completes or fails.
- Proof: `esplora::tests::backend_templates_share_expensive_admission_through_send` checks admission before template work and slot retention through successful and failed writes. `server::tests::listeners::expensive_query_saturation_preserves_shared_and_split_listener_service` checks refusal before provider calls and admission recovery on shared and split listeners.
- History reads use bounded pages and cursors preserving public Esplora cursor semantics.
- Cursors are the exact lowercase `txid` display text.
- Malformed, noncanonical (including uppercase or prefixed), unknown, and missing cursors restart from the beginning.
- A valid known cursor strictly excludes it and earlier entries.
- The cursor is the lowercase `txid` display text alone and carries no height.
- A `txid` duplicated across heights resolves to its newest covered occurrence.
- The confirmed page lists a duplicated transaction id once, at its newest covered occurrence.
- A page after a known cursor serves only the rows below it, so a paging client visits each listed record exactly once and terminates.
- Lag, reorg, or disabled capability returns the declared unavailable response, never an empty success.
- `/txs/chain[/<last_seen_txid>]` reads are bounded to the requested page (up to 25 items).
- Confirmation, block metadata, and transaction projections hydrate only the page slice, never the full history.
- Pruned or absent unselected older blocks do not fail earlier pages.
- Chain queries do not enumerate `ScriptLive` UTXOs or query mempool state.
- Sentinel `last == Some("")` (`/txs/mempool`) resolves mempool activity directly from locators without scanning history or taking block-metadata locks.
- Index refusals map by cause: `Retry`/`Unavailable` (lag, reorg, disabled capability, missing/pruned body) are 503; `Storage` (failed/corrupt body read, corrupt index row) is 500.

### `API-10`: Broadcast and preview through the admission gateway

- `sendrawtransaction`, `submitpackage`, `testmempoolaccept`, Esplora `POST /tx`, and P2P ingress reach the single `MempoolGateway` (`POL-02`).
- Each committing producer carries an explicit `AdmissionOrigin` and its own request fee limits.
- `submitpackage` accepts one transaction or one child after up to 24 independent parents (`POL-05`).
- The child must spend at least one output from each parent. The parents must not spend one another's outputs.
- An empty array or more than 25 transactions returns `-8`. Invalid topology returns `-25` before admission.
- The gateway first admits individually eligible transactions. If the child fails, the gateway keeps the parents it admitted individually. It retries qualifying members as one atomic package (`POL-02`).
- `replaced-transactions` lists the transaction IDs that the gateway replaced, including an eligible TRUC sibling. If no replacement occurred, the array is empty.
- Named and positional `package`, `maxfeerate`, and `maxburnamount` feed the same owner; burn guards run before mutation.
- Esplora `POST /tx` exists on both `/api` and `/esplora` with `AdmissionOrigin::Esplora` and a fixed 10,000,000 sat/kvB request ceiling.
- Its hex body provides no fee override.
- RPC keeps its own default plus `maxfeerate` override; peer ingress has no request cap.
- The gateway owns fee verification and authoritative mutation.
- Preview runs the identical pipeline and mutates nothing (no membership, estimator, relay, admission sequence, or victims; `POL-06`).
- `testmempoolaccept` returns preview rows in the frozen Core 31.1 shape with frozen reject-reason strings.
- Raw transaction materialization shares one `Context` admission across RPC bindings and Esplora: at most eight active requests and 8 MiB of aggregate reserved wire bytes, acquired before hex decoding and held through the handler's projection or gateway call. `sendrawtransaction`, `submitpackage`, `testmempoolaccept`, `decoderawtransaction`, `compressrawtransaction`, and raw entries in `generateblock` use this owner (`crates/wire/src/tx_decode.rs`). A package reserves all of its raw entries before decoding any entry.
- `generateblock` MUST reserve only its raw transaction entries. A transaction ID uses the parser's `Txid::from_str` classification and consumes no decode bytes. A request without raw entries consumes no decode slot.
- Authenticated raw transaction input and aggregate package hex are bounded before decoding by the existing HTTP envelope's 16 MiB hex / 8 MiB wire allowance, not by broadcast standardness. Direct dispatch above that allowance answers `-22`; actual HTTP envelope overflow keeps its existing refusal. Decode budget exhaustion answers retryable RPC `-1` or Esplora HTTP 503. Neither uses a blocking-wait slot or changes registry execution classes; the compressed-transaction methods keep their existing blocking classification and tighter format limits.
- Primitive native decode heap is bounded by `layout::decode_reservation` over the admitted wire bytes. Request bodies, parsed JSON, response serialization/socket buffers, and retained mempool entries have their existing owners and are not charged to this native decode budget. Existing connection limits still apply per listener; they do not constitute an aggregate byte reservation across listeners. This is not a whole-process RSS bound.
- The heap test counts requested allocation charges above each measurement baseline. It includes pending allocations and both buffers during reallocation. The native total adds the input vector's capacity. Its HTTP gate holds eight admitted server requests, checks refusal of a ninth request, then releases them. The measured window does not prove that every decoder reaches its peak at the same instant. It excludes preexisting buffers except the native input vector, allocator metadata, and RSS.
- Proof: `tx_decode::tests::byte_and_worker_reservations_are_shared_and_released`, `tx_decode::tests::rpc_and_public_broadcast_refuse_before_decode_without_taking_blocking_slots`, and `tx_decode::tests::oversized_hex_and_package_do_not_consume_a_reservation` check shared byte and worker admission, package limits, and reservation release. `server::tests::listeners::raw_transaction_budget_is_shared_across_public_and_authenticated_listeners` checks concurrent HTTP overload and public and authenticated exposure. `handlers::mining::tests::generateblock_raw_entries_share_the_decode_budget` checks raw-entry refusal and release; `generateblock_without_raw_entries_does_not_use_the_decode_budget` and `generateblock_charges_only_raw_transaction_bytes` in that module check exclusion of transaction IDs and empty lists. The registered `tx_decode_heap` executable's `raw_transaction_heap_is_bounded_for_single_and_concurrent_inspection` test measures native retained and peak heap, inspection projection, eight overlapping admitted authenticated witness-heavy HTTP requests, and public oversize refusal. Its fixture ceiling is not a bound on all response shapes or real allocator RSS. Existing `handlers::tx::tests` and Esplora broadcast tests retain valid broadcasts, oversize Core policy outcomes, and inspection beyond standard weight.
- Esplora `POST /tx` keeps its own broadcast hex bound and answers 400 beyond it.
- A transaction above `MAX_STANDARD_TX_WEIGHT` reaches the gateway: `sendrawtransaction` answers Core `-26` (`tx-size`), preview marks its row `tx-size`, and packages above `MAX_PACKAGE_WEIGHT` report Core `package-too-large` rows.
- Broadcast rejections map to the Esplora dialect: a rejected transaction is a 400 with the reason, not a retryable 503.

### `API-11`: BIP22/BIP23 template extras

- Owner: `template_from_candidate` in `crates/node/src/mining/coordinator.rs` via `MiningService::get_block_template`.
- JSON projection: `render_block_template` in `crates/wire/src/handlers/mining.rs`.
- Capabilities are the producer's implemented set (`proposal`, `longpoll`).
- Client-advertised names are not echoed back.
- `submitold` and `workid` are unmodeled BIP23 extras and are never emitted.
- On signet, the template carries `signet` in `rules` (mandatory) and `signet_challenge`.
- `signet_challenge` is the default challenge owned by `Network::signet_challenge`.
- Other networks omit `signet_challenge`.
- `longpollid` is `{tip_be_hex}{mempool_sequence}`.
- It includes `:{fee_delta_sequence}` when the fee-priority revision is nonzero.
- An id without the suffix means fee revision zero.
- Malformed ids (including invalid UTF-8 split boundaries) are rejected without panicking.
- A successful `prioritisetransaction` publishes a new fee generation.
- The next template keeps tip and membership, advances the fee component, and wakes long-poll waiters with that id.
- Admissions invalidate older membership generations and wake long-polls.
- The next template read captures membership and fee revisions together.
- `getblocktemplate` never carries a coinbase budget.
- Typed `BlockTemplateRequest.coinbase_budget` is `None` for every RPC request.
- Ordinary node templates reserve 8,000 WU for the block header, transaction count, and external coinbase by default. The configured `block_reserved_weight` is clamped to 2,000 through 4,000,000 WU, as in Core v31.1 `ClampOptions`.
- Ordinary node templates reserve at least 400 coinbase sigop cost. The actual local coinbase cost is used when it is larger than either reserve.
- Before cache publication, the node validates each newly assembled or prepared candidate through the chainstate proposal path. Invalid candidates return a rejection and are not served. Validation does not commit the block, require solved PoW, or check a signet solution.
- A generation change during validation retries assembly. Mining cache and mempool locks are not held during chainstate validation.
- Joined ordinary and reusable budgeted requests share one validation result for a prepared candidate. A refusal reaches every joined request without cache publication. Proof: `joined_prepared_requests_share_validation_and_its_refusal` in `crates/node/src/mining/coordinator.rs` uses a validation barrier to check one validation and the shared result.
- Shutdown and a validation panic release joined requests. A later request can retry a failed flight. Proof: `interrupted_validation_releases_joiners_without_publishing_failure` in the same module checks panic recovery, shutdown refusal, and released waiter accounting.
- `CandidateContext.coinbase_reserve` states this policy. A complete local coinbase can use `CoinbaseReserve::EXACT`; production templates use the immutable node configuration.
- Only the typed `MiningControl` embedder (experimental SV2 regtest adapter in `tools/stratum-sv2`) sets a coinbase budget.
- A budgeted candidate leaves that room in the coinbase with a budget-qualified id.
- The ordinary candidate is used when it already admits the budget.
- The qualifier is not RPC contract: RPC callers never receive it, and long-poll waits compare generations only.

Proof: `mining::template::tests::ordinary_templates_reserve_external_coinbase_weight` and `ordinary_templates_reserve_external_coinbase_sigops` in `crates/wire/src/mining/template.rs` check both sides of the exact reserve limits.
`mining::tests::templates_reject_missing_inputs_without_mutating_chainstate` in `crates/node/src/mining.rs` checks ordinary and budgeted refusal against full coin rows, CoinStats, pool entries, priorities, and revisions.
`validation_generation_change_retries_before_propagating_rejection` in `crates/node/src/mining/coordinator.rs` checks that obsolete validation cannot publish a candidate.

### `API-12`: Mainnet template operational gates

- Owner: `ensure_template_ready` in `crates/wire/src/handlers/mining.rs`.
- Template mode on mainnet requires at least one live peer in `PeerTable`.
- Template mode on mainnet also requires leaving IBD (`!ctx.chain.ibd.is_active(now, network)`, latch in `crates/chain/src/chain/ibd.rs`).
- Failures return Core `-9` (`bitcoin-rs is not connected!`) and `-10` (`bitcoin-rs is in initial sync and waiting for blocks...`).
- Proposal mode skips these gates.
- Non-mainnet networks skip these gates (Core `IsTestChain()`).

### `API-13`: `submitheader`

- Owner: `MiningCoordinator::submit_header` in `crates/node/src/mining.rs`.
- RPC decodes hex and projects the result; it does not admit headers.
- Reject projection is `header_reject_reason` in `crates/wire/src/mining/bip22.rs`.
- Authoritative admission is `Chainstate::admit_headers`.
- Decode failures (invalid hex, fewer than 80 bytes) return Core `-22` (`Block header decode failed`).
- Extra bytes after an 80-byte header are ignored (Core `DecodeHexBlockHeader`).
- For an unknown header, the previous header MUST already be in the block tree.
- An empty tree admits the network genesis root.
- Otherwise, the call returns `-25` (`Must submit previous header (HASH) first`) before PoW validation, including invalid targets.
- Admission uses `accept_headers`, the same gate as inbound P2P headers.
- Known-valid duplicates (including genesis) succeed.
- Known-invalid duplicates return `-25` (`duplicate-invalid`).
- Extending node-marked-invalid returns `-25` (`bad-prevblk`).
- Other invalid headers return `-25` with Core reasons (`high-hash`, `bad-diffbits`, `time-too-old`, `time-too-new`, `bad-version(0x%08x)`, `time-timewarp-attack`).
- Success is JSON `null`.
- Header-only admission does not apply the block or publish a mining generation.

### `API-14`: GBT client-rule negotiation

- Owner: `ensure_client_rules_for_template` and `ensure_client_supports_mandatory_rules` in `crates/wire/src/handlers/mining.rs`.
- Template mode requires the client to list `segwit`.
- On signet, template mode also requires `signet`.
- Failures return Core `-8` with Core exact messages (`getblocktemplate must be called with the segwit rule set ...`, `... signet rule set ...`).
- Signet is checked first (Core v31.0 `src/rpc/mining.cpp`).
- Checks run before assembly; proposal mode skips them.
- After assembly, any remaining mandatory template rule the client omitted returns Core `-8` (`Support for 'NAME' rule requires explicit client support`).

### `API-15`: `submitblock` decode

- Owner: `decode_submitted_block` in `crates/wire/src/handlers/mining.rs`.
- Admission stays on the single `MiningControl::submit_block(BlockImage)`.
- The node receives the same `BlockMemory` owner used by network ingress. It accounts the submitted raw allocation and metadata before commit admission. Unique buffers retain their allocation; shared buffers receive a separately reserved copy. A budget refusal returns operational `Unavailable` before chain or pool mutation. Proof: `mining::tests::local_submissions_account_backing_and_witness_rebuilds` and `local_submission_budget_refusal_preserves_state_and_duplicate_results` in `crates/node/src/mining.rs` check ownership, witness rebuilding, refused state, and resumed submission.
- The decoder hex-decodes the input and runs one shared decode via `BlockImage::from_prefix`.
- It retains only the consumed prefix and discards the remainder.
- Invalid hex or an incomplete block returns Core `-22` (`Block decode failed`, Core `DecodeHexBlk`).
- Extra bytes after a complete block are ignored.
- This decoder is the external decoding boundary, and its bytes are not the exact request payload.
- A second dummy argument is accepted and ignored (BIP22).
- A third argument returns Core `-1`.

### `API-16`: GBT proposal request parsing

- Owner: `parse_block_template_request` in `crates/wire/src/handlers/mining.rs`.
- An unknown or non-string `mode` returns Core `-8` (`Invalid mode`).
- Proposal does not require listing the `proposal` capability.
- Missing `data` returns Core `-3` (`Missing data String key for proposal`) with no `invalid type:` prefix.
- Decode uses `decode_submitted_block` (`API-15`): `-22` `Block decode failed`, leftover bytes ignored.
- Proposal consumes the decoder output via `payload.into_block()` into `Proposal`, discarding retained bytes.
- It dry-validates and never persists.

### `API-17`: `submitblock` uncommitted witness nonce

- Owner: `update_uncommitted_block_structures` in `crates/wire/src/mining/coinbase.rs`, called from `MiningCoordinator::submit_block` in `crates/node/src/mining.rs`.
- The miner applies read-only fill-need signals on the borrowed payload and submits directly when no fill applies (no re-encode/clone).
- Only a possible fill trial-clones and submits `from_local` of the filled clone.
- The previous header must be known, and SegWit must be active for the height.
- If the coinbase has a BIP141 commitment output and its witness is empty, `submitblock` inserts the 32-byte reserved nonce (Core `UpdateUncommittedBlockStructures`).
- An existing coinbase witness is left unchanged.
- Proposal mode does not fill.

### `API-18`: `submitblock` and proposal duplicate vocabulary

- Owner: `MiningCoordinator::known_block_result` in `crates/node/src/mining.rs`.
- GBT proposal looks the hash up first (Core `LookupBlockIndex`).
- A connected scripts-valid body returns `duplicate`.
- An `Invalid` block returns `duplicate-invalid`.
- Any other tree entry (including a header-only tip) returns `duplicate-inconclusive`.
- `submitblock` matches Core v31 `ProcessNewBlock`: a previously connected scripts-valid body (including after a later reorg) is `duplicate`.
- A header admitted by `submitheader` still receives the body.
- A precheck under the chain-transition lock can return an existing committed duplicate before allocating. New bodies release that precheck lock before memory reservation, then repeat duplicate classification under the transition lock held through apply. Proof: `mining::tests::local_submission_budget_refusal_preserves_state_and_duplicate_results` in `crates/node/src/mining.rs` checks that a committed duplicate remains `duplicate` when image admission is full.
- Concurrent submissions of one body cannot race into a previous-tip refusal.

### `API-19`: BIP22 reject reasons

- Owner: `bip22_reject_reason` in `crates/node/src/mining.rs` for `ApplyError` arms, delegating to `consensus_reject_reason` and `chain_reject_reason` in `crates/wire/src/mining/bip22.rs`.
- Proposal and `submitblock` project apply and consensus failures as Core `GetRejectReason` strings (`bad-cb-missing`, `bad-txnmrklroot`, `bad-cb-amount`, `high-hash`, `time-too-old`, ...).
- Operational refusals (`Shutdown`, a closed-for-recovery chainstate) stay `inconclusive`.
- The first failing check names the reason.
- Context-free checks run in Core `CheckBlock` order: merkle root and mutation, size limits, coinbase placement, transaction checks, then legacy sigops.
- Witness malleation and block weight run after them, in Core `ContextualCheckBlock` order.
- Owner: `verify_block_rules_precomputed` in `crates/consensus/src/verify_block.rs`.
- `SpendChecks::walk` walks the transactions of a connected block once. When the block skips script verification, the non-script input, value, and locktime checks of each non-coinbase transaction run inline, and an inline failure returns before any sigop, maturity, or sequence failure held from an earlier transaction.
- Owner: `SpendChecks::check` in `crates/chain/src/connect.rs`.
- Subject to that inline return, the check precedence is:
  1. The input and value checks of each transaction. Script verification does these checks when it runs. When the block skips script verification, `SpendChecks` does them.
  2. The block sigop cost.
  3. Coinbase maturity.
  4. BIP68 sequence locks.
  5. After a successful walk, the block value totals and the coinbase amount (`bad-cb-amount`) are checked.
- In one rule, the first failing transaction names the reason.
- Core checks these rules transaction by transaction. Thus a block that fails more than one of these rules can have a different reason than in Core. The order does not change which blocks are valid.
- Proof: a tagged test checks the order on the direct, proposal, window, and assume-valid paths. The evidence index gives the executable reference.
- A body without a coinbase holding a 64-byte witness-stripped transaction is a mutated body, not an invalid header, and still projects `bad-cb-missing`.
- A signet block failing BIP325 solution is `bad-signet-blksig`, checked at commit after block rules and not by proposal mode.
- Storage, UTXO, durable-head, and internal-verifier failures propagate as `MiningControlError::Failed`, never as BIP22 rejection (same for `generateblock` prevalidation).
- Consensus `Display` remains log text; this mapping is the BIP22 wire owner.

### `API-20`: GBT `vbrequired` is always 0

- Owner: `template_from_candidate` in `crates/node/src/mining/coordinator.rs` via `MiningService::get_block_template`.
- Signalling deployments read from the applied tree through the node `ChainContextSource`.
- Core v31 hardcodes `vbrequired` to 0.
- Signalling deployments still appear in `vbavailable`.
- Locked-in bits are not OR'd into `vbrequired`.
### `API-21`: BIP141 witness malleation reasons

- Owner: `check_witness_malleation` in `crates/consensus/src/verify_block.rs`.
- Core `CheckWitnessMalleation` distinguishes three BIP22 strings.
- Commitment present with coinbase witness not a single 32-byte element maps to `bad-witness-nonce-size`.
- Commitment present with well-formed nonce but hash mismatch maps to `bad-witness-merkle-match`.
- Witness data without a commitment, or before SegWit, maps to `unexpected-witness`.
- Proposal does not fill an omitted nonce (`API-17` is `submitblock`-only).
- Therefore, an empty coinbase witness with a commitment returns `bad-witness-nonce-size`.
- `bip22_reject_reason` maps the consensus variants.
- Consensus `Display` remains log text.

### `API-22`: GBT `coinbaseaux.flags` is empty hex

- Owner: `render_block_template` in `crates/wire/src/handlers/mining.rs`.
- Core v31 emits `coinbaseaux: { "flags": HexStr(COINBASE_FLAGS) }`.
- The flags bytes are empty, so the hex string is `""`.
- An empty object is not the Core shape.

### `API-23`: `prioritisetransaction` dummy and `fee_delta`

- Owner: `prioritisetransaction` in `crates/wire/src/handlers/mining.rs`.
- Core reads `fee_delta` from params[2].
- The deprecated dummy (params[1]) MUST be omitted, null or numeric zero.
- Any other value returns `-8` (`Priority is no longer supported, dummy argument to prioritisetransaction must be 0.`).
- Two-argument calls do not treat params[1] as `fee_delta`.

### `API-24`: `prioritisetransaction` refuses pooled dust

- Owner: `prioritisetransaction` in `crates/wire/src/handlers/mining.rs`.
- Core v31 rejects a mempool transaction with dust outputs when `require_standard` is set.
- That rejection returns `-8` (`Priority is not supported for transactions with dust outputs.`).
- `require_standard` follows Core's `-acceptnonstdtxn` default (enforced everywhere except regtest).
- Absent txids (fee-delta overlay only) are not checked.
- Dust detection uses the pool dust-relay fee via `tx_has_dust_outputs`.
- The wallet-facing subset of this surface (tip, fees, address/script queries, Esplora broadcast, key-free node RPCs) is owned by [wallet-facing.md](wallet-facing.md).

### `API-25`: `getmininginfo` omits unset optional fields

- Owner: `render_mining_info` in `crates/wire/src/handlers/mining.rs`.
- Core pushes `currentblockweight`, `currentblocktx`, and `signet_challenge` only when set.
- Unset optional fields are omitted, not JSON `null`, via `typed_to_sonic_omitting_nulls`.

### `API-26`: `estimatesmartfee` parameters and Esplora fee estimates

`estimatesmartfee` and `estimaterawfee` in `crates/wire/src/handlers/util.rs` read the pool's [fee estimator](mempool-policy.md#fee-estimation-and-history).
Both RPCs require an integer `conf_target` from 1 through 1008 blocks.
An out-of-range target returns `-8` (`Invalid conf_target, must be between 1 and 1008`).
Both RPCs reject more than two arguments.

- `estimatesmartfee` uses the exact target in the shortest horizon that covers it. It returns that target in `blocks`, even without an estimate.
- `estimate_mode` is case-insensitive. `ECONOMICAL`, `UNSET`, `null`, and an omitted mode require at least 85% success. `CONSERVATIVE` requires at least 95%.
- An unknown mode returns `-8`. A non-string mode other than `null` returns `-3`.
- On success, the result includes `feerate` in BTC/kvB and omits `errors`. Otherwise, it omits `feerate` and includes `errors: ["Insufficient data or no feerate found"]`.
- `estimaterawfee` accepts a numeric `threshold` from 0 through 1 inclusive. An omitted or `null` threshold means 0.95. An out-of-range value returns `-8`. A nonnumeric value other than `null` returns `-3`.
- Each raw horizon rounds the target up to a multiple of its own `scale`. For example, at target 13, `short` is out of range, `medium` evaluates 14 blocks, and `long` evaluates 24.
- Each qualifying horizon returns `feerate` in BTC/kvB, `decay`, and `scale`. The RPC omits unsupported horizons and those without a qualifying rate. If none qualify, it returns `{}`.
- The raw result does not include Core's `pass` and `fail` bucket statistics. Neither RPC promises the same rates as Core.

Esplora `/fee-estimates` in `crates/wire/src/esplora/public.rs` uses the economical estimate for targets `1..=25`, `144`, `504`, and `1008`.
It reads all targets under one mempool read guard and releases the guard before formatting.
It multiplies the RPC rate in BTC/kvB by 100,000 to report sat/vB.
It omits targets without an estimate.

### `API-27`: `generateblock` txid and raw-tx parse errors

- Owner: `parse_generateblock_transactions` in `crates/wire/src/handlers/mining.rs`.
- A 64-character hex string is Core `Txid::FromHex`.
- A txid missing from the mempool returns `-5` (`Transaction {str} not in mempool.`, caller's string).
- Anything else is Core `DecodeHexTx`.
- Invalid hex or an incomplete transaction returns `-22` (`Transaction decode failed for {str}. Make sure the tx has at least one input.`).
- Raw-transaction hex is admitted before parse: hex longer than twice `MAX_WIRE_BYTES` or an aggregate over `MAX_WIRE_BYTES` returns `-22` (`raw transaction hex exceeds the request size limit`); a busy decode budget returns the retry refusal (`raw transaction decode budget exhausted; retry`). The block build owns validation after admission.

### `API-28`: `getprioritisedtransactions` `modified_fee` is satoshis

- Owner: `getprioritisedtransactions` in `crates/wire/src/handlers/mining.rs`.
- Core mining RPCs use satoshis, not BTC.
- `fee_delta` is an integer satoshi overlay.
- `modified_fee` (actual fee plus delta, present only when `in_mempool`) is the same unit.
- It is a JSON number in satoshis (Core `CAmount`).

### `API-29`: generate invalid-output text

- Owners: `generateblock_payout_script` in `crates/wire/src/handlers/util.rs`; `generatetoaddress` in `crates/wire/src/handlers/mining.rs`.
- `generatetoaddress` refuses a non-address with `-5` (`Error: Invalid address`).
- `generateblock` tries a descriptor first (`require_checksum = false`).
- Ranged and multipath descriptors return `-8` (`API-31`).
- On parse failure, the text is tried as an address.
- A miss returns `-5` (`Error: Invalid address or descriptor`, Core `src/rpc/mining.cpp`).
- A failing supplied checksum is refused through that fallback, not `CheckChecksum` wording.

### `API-30`: `generateblock` `TestBlockValidity` before solve

- Owner: `MiningCoordinator::generate` in `crates/node/src/mining.rs`.
- Core v31 `generateblock` runs `TestBlockValidity` with `check_pow = false`, `check_merkle_root = false` before `GenerateBlock`.
- Failure returns Core `-25` (`TestBlockValidity failed: {reason}`) where `{reason}` is the BIP22 `GetRejectReason` string (`API-19`).
- This pre-check applies only to `Ordered` selection (`generateblock`).
- An ordered candidate refused by the mining sigop preflight also returns this `-25` (`bad-blk-sigops`), not an operational `Failed`.
- `generatetoaddress` (`Mempool`) skips the ordered pre-check. Its fresh candidate passes the same assembly validation as a served template before solve.
- Both generate paths retain the applied tip hash and commit for each attempt. Mempool selection reads membership and fee priority together. Later admissions and fee edits do not cancel that candidate. A solved block can omit a later fee adjustment. Template and pool job freshness still use both revisions (`API-11`).
- If the tip or commit changes, or validation reports a stale parent, generation retries. Submission checks the tip and commit under the chain transition lock after it closes mempool admission. A committed block is never retried. Proof: `mining::tests::fresh_submission_rechecks_generation_under_transition_and_reopens_admission` checks refusal after a competing commit. `fresh_submission_commits_across_fee_changes_while_waiting_for_admission` and `fresh_submission_commits_after_fee_changes_past_generation_check` check that fee edits before and after the comparison do not prevent a commit.
- If submission finds a duplicate after the final generation check, generation returns the solved hash only if the block is on the applied chain. It does not apply the block again. If the block is disconnected and the tip or commit changed, generation retries. `submitblock` still returns `duplicate` (`API-18`). Proof: `mining::tests::generated_duplicate_succeeds_only_on_the_applied_chain` checks the tip, an active ancestor, and a disconnected block.
- Read-only generation checks the tip and commit again after proposal validation and before returning a block.
- A requested block has at most eight assembly attempts. Retries share its remaining nonce budget, including successful hashes discarded after a chain change.
- The check calls `apply::validate_block` directly (`ApplyIntent::Propose` already skips hash-meets-target), not GBT `propose` (`API-18` vocabulary).
- Shutdown and a closed-for-recovery chainstate stay `Unavailable`, not `TestBlockValidity`.
- Local serialization reserves the conservative raw-plus-layout bound on the existing node ledger before allocation. The raw receipt follows any early-relay byte clone; local metadata releases with its image owner. A memory refusal stays operational `Unavailable`. Proof: `mining::tests::local_generated_backing_stays_charged_until_last_reader` in `crates/node/src/mining.rs` checks the actual generation path through commit and the final raw slice.

Proof: `mining::tests::templates_reject_missing_inputs_without_mutating_chainstate` in `crates/node/src/mining.rs` checks fresh generation refusal without chain or pool changes.
`fresh_mempool_validation_preserves_verdict_across_pool_revisions` in `crates/node/src/mining/coordinator.rs` checks that both revision changes preserve validation successes and failures.
`generate_accepts_pool_churn_but_retries_commit_changes` and `ordered_generation_bounds_stale_parent_retries_before_solving` check the retry conditions and the eight-attempt bound.
`mining::template::tests::solving_consumes_one_attempt_per_hash_and_preserves_exhaustion` in `crates/wire/src/mining/template.rs` checks first-attempt success, zero budget, exhaustion, and nonce wrap.
`generateblock_validity_wraps_bip22_reason` and `generateblock_validity_keeps_shutdown_operational` in `crates/node/src/mining.rs` retain the ordered error distinction.

### `API-31`: `generateblock` multipath, ranged, and Expand errors

- Owner: `generateblock_payout_script` in `crates/wire/src/handlers/util.rs`.
- Core `getScriptFromDescriptor` throws before the address fallback.
- More than one parsed descriptor returns `-8` (`Multipath descriptor not accepted`).
- `IsRange()` returns `-8` (`Ranged descriptor not accepted. Maybe pass through deriveaddresses first?`).
- An `Expand(0)` failure returns `-5` (`Cannot derive script without private keys`).
- Multipath is checked first (Core `descs.size() > 1` before `IsRange()`).
- A descriptor that is both reports the multipath error.

### `API-32`: `gettxspendingprevout` mempool snapshot

- Owner: `Mempool::outpoint_spender` owns the spending-index lookup and its typed consistency failure.
- The adapter validates all inputs before taking one gateway read guard.
- It captures spending references for every outpoint under the guard, and serializes after release.
- Results preserve query order, duplicates, and caller `txid` spelling.
- A row without a mempool spender carries only `txid`+`vout`.
- No confirmed-spend history is queried.
- Positional and named `outputs` and `options`, flattened named options, and the `args` prefix accept Core 31.1's `mempool_only` and `return_spending_tx`.
- Default is mempool-only; requested `spendingtx` uses full consensus serialization including witness.
- With `mempool_only=false`, a missing mempool spender fails with Core `-1` unavailable-txospenderindex error.
- An inconsistent index becomes an internal error, never an unspent result.
- Empty lists, strict object keys, txid syntax, and signed 32-bit nonnegative `vout` follow the pinned reference.
- After successful named binding, excess positionals return Core `-1` and missing outputs keeps local `-32602`.
- Core uses `-1` help for no-arguments and excess-arity, but `-3` for an outputs hole created by named options.
- Native keeps its missing-outputs error there; explicit null matches Core `-3`.
- Duplicate and unknown names, option conflicts, and positional/named collisions keep Core earlier `-8` errors.
- Overlong `args` prefixes also return those errors.
- The registry declares these validation deviations.
- Handler state is O(requested outputs).
- It never scans or clones the full mempool.

### `API-33`: Core snapshot export and chainstate reporting

- This node does not implement `loadtxoutset`.
- `getchainstates()` reads the published applied tip once and reports the canonical chainstate from that tip. It does not enter write admission or take chain-transition exclusion.
- Proof: `snapshot::tests::reports_canonical_tip_when_apply_admission_is_closed` in `crates/node/src/snapshot.rs` verifies the published height and hash after write admission closes.
- `headers` is the best admitted header height.
- The chainstate reports `blocks`, `bestblockhash`, `validated`, and `verificationprogress` when a known cumulative count permits the transaction-based estimate.
- Unknown progress is omitted. The snapshot base, Core difficulty and cache-allocation fields are omitted.

- `dumptxoutset(path, "latest")` writes the applied tip UTXO set as an unmodified Core v2 snapshot.
- Positional `[path, type]` and named `{ "path": path, "type": "latest" }` are accepted.
- The registry marks it `Deviation`: only `"latest"` is served.
- Rollback snapshots and `options` with `rollback` or `in_memory` are refused.
- Block commits wait only for snapshot capture. They can proceed during encoding.
- Cancellation and output rules below apply.
- `type` is required and MUST be `"latest"` (Core 31.1).
- Missing, null, empty, or any other string returns `-8`.
- An unknown named parameter (e.g. `rollback`) also returns `-8`.
- Relative `path` resolves below the datadir and its final component MUST be UTF-8.
- Nothing is ever replaced: any existing destination (including named pipes) is refused with `-8`.
- Under chain-transition exclusion, the export pins one committed coin snapshot. It captures the applied tip, chain transaction count, and unspent output count under the same exclusion.
- It releases exclusion and logs the hold time before the first encoder write. The encoder streams rows in Core order from that snapshot only.
- A later commit does not change the exported bytes or metadata. If the encoded coin count differs from the captured count, the export fails.
- The encoder releases the snapshot on success, cancellation, or failure. The export does not retain it during the final buffer flush, file sync, or publication.
- The writer accumulates `txoutset_hash` in the same pass (no second hashing or read-back).
- At most one export runs at a time; a second is refused with `-32603`.
- No producer-side base-vs-anchor check exists; the importing node supplies trust.
- The request latch or node shutdown stops the export.
- The latch is polled before temp-file creation, before first encoder write and every 5,000 coins, and before publication.
- Expiry of the RPC connection triggers the request latch. Cancellation is cooperative. It cannot interrupt a wait for exclusion or a blocked file write.
- An interrupted export answers `-1` and publishes nothing.
- The call takes one bounded blocking-quota slot (`API-34`), and a full quota answers `-1`.
- Output is a sibling temporary file (`<name>.<pid>.incomplete`) created with `create_new`.
- It is written through a 64 KiB buffer, fsynced, and length-checked against the encoder byte count.
- The file is then atomically renamed into place with no-replace semantics, followed by a directory fsync.
- Prior existence checks cannot exclude concurrent creators.
- A drop guard removes the temp file on non-publishing returns.
- Crashes, kills, power loss, or failed removal (warn-logged) can leave one behind.
- Final directory-fsync failure is reported although the file is in place.
- Only Linux, Android, Apple and Redox targets have atomic no-replace rename; other platforms refuse before taking any lock.
- Export result: `coins_written` (unspent outputs), `base_hash`, `base_height`, absolute `path` (parent canonicalized; non-UTF-8 replaced only in display), `txoutset_hash` (`hash_serialized_3` in display order), and `nchaintx`.
- Error codes: `-8` for refused destination (including races between check and rename), unusable output dir, uncreatable temp file, `type`, and named-parameter refusals.
- Interrupted export or full blocking quota returns `-1`.
- Error `-32603` covers no-rename platform, closed admission, missing applied tip, unestablished chain tx count, concurrent export, and encode/write/length/sync failure.
- Proof: `snapshot::tests::export_keeps_the_captured_coins_and_tip_during_a_commit` checks the Core bytes and metadata after a concurrent block commit.
- Export evidence needs the pinned Core 31.1 `bitcoind`.
- Test `e2e/tests/snapshot_export.rs::bitcoin_rs_export_is_accepted_by_a_fresh_core_node` submits the 200 fixture blocks and compares against `testdata/storage/fixtures/core-v2/core200.dat`.
- The test loads the export into a fresh Core node.
- The test fails (does not skip) when the binary is missing or its digest differs per `crates/wire/core-compat.toml` (`scripts/install-bitcoind.sh`).
- This covers regtest height-200 only; there is no mainnet memory, throughput, or commit-blocking claim.

### `API-34`: Active-tip waits

- `waitfornewblock`, `waitforblock`, and `waitforblockheight` observe the Chainstate-owned durable applied tip through `chain::ActiveTipWait`.
- Header-only admission and mempool changes do not publish the active tip.
- No mining capability is required.
- New-block waits compare hashes including the optional Core `current_tip`.
- Block waits require the target to equal the current tip.
- Height waits compare the signed target against the current height.
- A missing `current_tip` captures the starting hash once.
- Deadlines are absolute milliseconds; zero or null means indefinite.
- Negative timeouts return Core `-1`.
- Timeout and cancellation return the current tip.
- The notification gate serializes publication, shutdown, predicate checks, and parking (no duplicate tip value, no I/O).
- A satisfied predicate releases the gate before acquiring transition exclusion and rechecks the settled tip.
- An intermediate reorg prefix cannot satisfy success.
- Timeout, caller cancellation, and normal, recovery, or explicit-closure returns yield the latest durable published prefix without waiting out a busy transition.
- Connect, grouped-connect, and disconnect publish only after durable-head commit.
- A published prefix can be durable without being the final tip of an in-flight reorg.
- This bounded return differs from Core final `GetTip` under `cs_main` and is an explicit deviation.
- Unsatisfied predicates sleep on a condition variable without periodic chain reads.
- Normal shutdown, recovery closure, and explicit owner closure wake waiters.
- RPC-server-only shutdown sets the bound dispatcher's cancellation latch before waking the owner and does not stop chainstate.
- Each binding owns its dispatcher latch and quota.
- Rebinding the same `Context` creates a fresh dispatcher while old requests keep the old latch.
- Registry execution metadata classifies the three waits, `scantxoutset` `start`, and template `getblocktemplate` with a string `longpollid` as `Blocking`.
- The rows for `verifychain`, `dumptxoutset`, `gettxoutsetinfo`, `getblockfilter`, `savemempool`, `importmempool`, `compressrawtransaction`, and `decompressrawtransaction` carry the same class.
- `getblockfilter` waits only for pending filter publication. A dispatcher stop or a one-second deadline ends the wait. Status and peer range requests do not wait.
- `gettxoutproof` and `decoderawtransaction` take the request latch but stay ordinary: one block body or one body-bounded decode takes no blocking slot and closes no keep-alive.
- Every `Handler::dispatch` of a classified call (direct, batch, notification) acquires its dispatcher bounded blocking quota.
- A bound listener permits one fewer classified call than one source may hold.
- The formula is `max_connections - max_connections/4 - 1` (95 of 128; zero with one worker).
- A standalone dispatcher defaults to 16.
- Admission never waits; scan status and abort stay ordinary.
- Connection admission: a listener holds at most `max_connections` live connections.
- One source holds at most `max_connections - max_connections/4` (96 of 128) so a rounded-down quarter stays open to others.
- Refused connections get HTTP 503 `busy`.
- Pools below four workers keep no per-source share.
- Defaults are one shared listener with 128 connections.
- `public_bind` moves HTTP query and broadcast to an independently bounded listener while authenticated JSON-RPC stays on `rpc_bind` (`WF-02`).
- `rpc_max_connections` and `public_max_connections` independently default to 128 and MUST be positive.
- All admitted connections (including incomplete heads, idle keep-alives, blocking requests) count; neither binding is exempt.
- Each accept loop may additionally hold one refused socket while writing its 503, bounded by the idle timeout.
- This isolates connection capacity only, not CPU, descriptors, storage, or locks.
- The node RPC `Context` owns Esplora script-query admission, shared across listeners and `/api`/`/esplora`.
- Address and scripthash summaries, UTXOs, and transaction histories (including summary/mempool and chain pages) reserve one of `esplora_max_queries` slots before capturing the chain view or querying indexes.
- The positive limit defaults to 2 and is independent of connection and JSON-RPC blocking admission.
- Exhaustion returns HTTP 503 `expensive Esplora query limit reached` without queuing or index/body work.
- Script-query permits release after projection and generation checks. Backend bulk and template permits release when the HTTP response write completes or fails.
- Cheap tip and status routes are exempt.
- Per-query budgets and HTTP 422 script-limit errors remain unchanged.
- Fixed-name active, rejected, and execution-latency metrics have no user-input labels.
- This bounds optional query concurrency, not foreground CPU or storage latency (`SYNC-03`).
- An empty accept queue waits on listener readiness (connections wake it immediately).
- The read-only atomic shutdown latch has no notifier so the wait uses a 20-ms readiness timeout.
- Timeout alone does not retry accept.
- Accepted streams keep blocking worker I/O and the configured idle timeout (30 s node default, Core `-rpcservertimeout`).
- Readiness setup and wait failures stop the listener through its existing exit path.
- Interrupted and aborted accepts retry immediately.
- Other accept errors (including descriptor exhaustion and Linux pending-connection `EOPNOTSUPP`) warn and retry after 100 ms with shutdown checked each attempt.
- Invalid-input and not-connected listener errors remain fatal; accepted-socket setup failures drop only that connection.
- Once reading starts, the request head MUST complete within 10 s and the body within 60 s.
- Keep-alive waits use the listener idle timeout.
- The body buffer grows with received bytes as in Core HTTP server.
- The buffer grows to at most twice received bytes or 8 KiB past them, never beyond the declared `Content-Length` of at most 16 MiB.
- A short body is a framing error.
- Admission exhaustion is the intentional `-1` error (`RPC blocking request limit reached`).
- HTTP requests containing a classified blocking call close keep-alive after their response, including refusals.
- Notification-only calls keep HTTP 204 and mixed batches keep response order.
- A template `getblocktemplate` with a string `longpollid` counts toward the quota and closes keep-alive.
- Overload answers the same `-1`, not Core HTTP 503.
- A long-poll is not on the RPC cancellation latch.
- Absent or null `longpollid` uses ordinary handling.
- Other non-string values fail with `InvalidType` before waiting.
- A string id is blocking-classified, and a malformed string id fails fast.
- Arity errors keep Core `-1` with concise usage, not the generated help body.
- These cancellation, overload, transport, and help differences are declared `Deviation`.

### `API-35`: Bounded public-descriptor UTXO scans

- `scantxoutset` accepts strings and `{desc, range}` objects with optional verified checksums.
- Fixed `addr` and `raw`, public `pkh`, `wpkh`, `sh(wpkh)`, and key-only `tr` are supported.
- Public wildcard and multipath derivation are also supported.
- Scalar ranges mean `[0,end]`.
- Array ranges include both endpoints.
- An omitted or null range on a wildcard uses `[0,1000]` per path (Core).
- A valid range on a non-wildcard descriptor is checked and ignored, including fixed multipath.
- Private keys, private-requiring derivation, Taproot trees, and other descriptors are refused as explicit Core deviations.
- Repeated alternatives within one multipath specifier are rejected with `-5` like Core (implementation-specific diagnostic).
- One transient reservation belongs to the resident `UtxoSet` scan image; a second start returns `-8`.
- Status is null when idle, else approximate progress.
- Abort requests cancellation and returns whether a reservation exists.
- Abort yields `success: false` with actual visited `txouts` plus only fully projected unspents.
- Ancestry-resolution aborts may leave these empty; amounts sum only the projected prefix.
- Errors and guard drops release the reservation.
- Input limits: 1,024 descriptors, 16 KiB per descriptor, and 1 MiB combined descriptor bytes.
- Limits also enforce 1,024 script expansions across objects/paths before dedup, and 1 MiB of distinct scripts.
- The aggregate expansion count is checked before pubkey derivation.
- A two-path wildcard with omitted range exceeds budget and needs a smaller explicit range.
- Duplicate descriptors consume budget.
- The reservation has a 60-second deadline.
- That deadline is checked during parsing, before each expansion, while waiting for exclusion, and every 256 coins or shard boundary.
- Traversal permits at most 250M coins, 10,000 matches, and 8 MiB matched script bytes.
- Projection caps estimated JSON materialization at 16 MiB including repeated descriptors.
- Retained-branch ancestry resolves requested distinct heights in one walk capped at 2M nodes.
- That walk uses timed lock acquisition and cancellation checks every 256 nodes.
- Limit failures return errors, never truncated success.
- Script lookup uses one bounded set; duplicate scripts keep the first descriptor attribution.
- Unspents follow Core outpoint order.
- `raw` and `addr` use shared script-descriptor inference.
- Pubkey descriptors keep specialized key/origin data and checksums.
- The applied publication and UTXO view are captured under chain-transition read exclusion.
- Creation hashes and confirmations use that retained publication even across a mid-projection reorg.
- Missing ancestry is unavailable, never fabricated.
- This bounded read blocks chain transitions; it is not Core's independent DB cursor.
- Active traversal observes shared RPC shutdown lifecycle.
- Blocking scan starts share the server bounded blocking admission while status and abort stay ordinary.
- No second HTTP pool or scan index exists.

### `API-36`: `stop` lifecycle control

- Owner: `stop` in `crates/wire/src/handlers/util.rs`, triggering the node's single graceful-shutdown latch (`Chainstate::request_shutdown`, the same latch the SIGTERM/SIGINT handler trips). No second shutdown path exists.
- The reply is this node's own status string (`bitcoin-rs stopping`); the latch is tripped before the reply is written, and teardown normally lets the reply finish before the process exits 0. The string deliberately differs from Core's (`Bitcoin Core stopping`, `src/rpc/server.cpp`): the functional framework discards the stop reply (`test_node.py` `stop` never reads it), so no test required Core-string equality, and this node does not imitate Core's identity elsewhere (`--version`). A context without attached node control (embedded/test use) answers `-32603`.
- Declared deviation: Core's hidden numeric `wait` argument is not honored — any positional argument is refused with Core `-1` while a non-empty named object is refused with `-32602` — and the node does not wait for other in-flight RPC connections to drain before exiting.
- Proof: `handlers::util::stop` unit tests (status string, shutdown trigger, missing control, argument refusal) and `e2e/tests/lifecycle.rs::stop_rpc_answers_the_node_status_and_exits_zero` (real binary, node-shaped reply, exit code 0 within a bounded wait).

### `API-37`: `gettxoutsetinfo` parameter arity

- `gettxoutsetinfo` accepts at most three parameters.
- The measured call is `["muhash", null, false]`.
- A fourth positional argument MUST return Core `-1` (`RpcError::Misc`).

### `API-38`: HTTP request-head framing

- Owner: the bounded head reader in `crates/wire/src/server.rs`.
- A carriage return in a request-head line MUST be followed immediately by LF.
- A bare carriage return produces HTTP 400 before route selection.
- The check applies to the request head. It does not modify body bytes.
- Accepted field text retains UTF-8 and horizontal tab support. Header lines can end with LF.
- Proof: `server::tests::bare_carriage_returns_in_request_heads_are_rejected` checks malformed request lines and header fields through the reader and HTTP response. `server::tests::request_head_validation_preserves_field_text_and_binary_body` checks accepted field text, LF header lines, partial reads, and unchanged binary body bytes.

### `API-39`: Consensus quarantine surfaces

- Owners: `crates/wire/src/handlers/quarantine.rs` (RPC), `MiningCoordinator` in `crates/node/src/mining.rs` (mining refusal), `respond` in `crates/wire/src/esplora.rs` (Esplora refusal), and `route` and `route_post` in `crates/wire/src/rest.rs` (REST refusal). Chainstate owns the state (`ARCH-09`), and storage owns the record (`RCV-16`).
- `getconsensusquarantine`, `setconsensusquarantine`, and `clearconsensusquarantine` are `Extension` rows. They are JSON-RPC methods, so they use the one RPC credential (`API-08`). The public listener never routes JSON-RPC (`RpcSurface::Public`).
- `getconsensusquarantine` takes no argument. It returns these fields. `quarantined` is a boolean. `record` is null, or it holds `source`, `reason`, `set_at`, `blockhash`, `height`, and `detail`. `unsaved_record` is null, or it holds the reason the write of `record` failed. `unreadable_record` is null, or it holds the reason the startup read failed. `rejections` is the bounded record of `ARCH-09`, newest verdict first, then the newest operational failure first. Each rejection has `hash`, `height`, `parent`, `category` (`consensus-invalid`, `operator-invalidated`, or `operational-failure`), `reason`, and `time`.
- `setconsensusquarantine` takes `source`, `reason`, `blockhash` (optional), `height` (optional), and `detail` (optional), by position or by name. `clearconsensusquarantine` takes `reason`, and the node log records it. Both return the status object plus `changed`. A set cleans the text of its evidence (`RCV-16`) and then quarantines the node, so a report with unclean text still quarantines it. A set changes nothing and answers `-8` when `blockhash` is not 64 hex digits or `height` is not a `u32`. A set without `source` or `reason` changes nothing and answers `-32602`. A clear with a reason outside the `RCV-16` limits changes nothing and answers `-8`, so the node stays quarantined. A set closes the gates before it writes the record. A set that passes the `blockhash`, `height`, `source`, and `reason` checks answers only after all work that holds the clear guard (`ARCH-09`) ends. That work is each pool block submission, each generated block submission, each payout call, and each pool reconcile page. This holds also for a set that finds the node already quarantined. The wait has no upper bound. A block submission holds its guard while it waits for the chain transition lock, and a long window apply can hold that lock. A payout call or a reconcile page holds its guard while it waits for the ledger writer lock. While the set waits, the node is quarantined and each refusal applies. If an operator clears the quarantine while a set waits, new guards can start, and the set waits for them too. When the write fails, the set answers `-32603` and the node stays quarantined. When no readable record is on disk, the node writes the held record again. It does so at each maintenance tick and at teardown (`RCV-16`). The next set also writes it. A set while quarantined answers `changed: false` and keeps the state, and the node logs the evidence of that later set. With a readable record, the answer holds the first record. After startup opened an unreadable record, the answer has `record: null` and the `unreadable_record` reason. A clear while no quarantine is set answers `changed: false`.
- `getblockchaininfo` adds `is_consensus_quarantined` beside `is_closed_for_recovery`. The `chain.consensus_quarantine` gauge is 0 when the quarantine is clear and 1 while it is set. The gauge is 2 while the node holds the record in memory only (`unsaved_record`). When the metrics listener is enabled, the node publishes the gauge when the recorder starts and at each change.
- While the quarantine is set, the node MUST NOT issue a block template or produce a block locally. The one exception is a pool block submission or a generated block submission that holds the clear guard before the quarantine is set. It commits, and the set answers after the commit. Template mode of `getblocktemplate`, `generatetoaddress`, and `generateblock` (also with `submit=false`) answer `-32603`. This is the operational refusal class of `API-30`. The coordinator checks again after template assembly, so a parked long poll does not return a template after a set. A `generate` call with `submit=false` checks again after it solves the block, so a set during the solve returns no block. No test lands a set inside that solve, because no seam reaches it. Proposal mode stays available, because it only validates.
- Operator `submitblock` stays available and the node processes the block like a block from a peer. The quarantine contains local production, not block receipt. Thus a block that an external miner built from a template served before the set can still reach the chain through `submitblock`. The node does not answer `inconclusive` (`API-19`), because it does not refuse the block. Blocks found through the local pool use `MiningControl::submit_pool_block`, which the coordinator refuses (`POOL-10`).
- A call to `preparepayoutbatch`, `getpayoutrequest`, `recordpayoutreceipt`, or `cancelpayoutbatch` that starts while the quarantine is set answers `-32603` and changes nothing (`POOL-10`). A call that holds the clear guard before the quarantine is set finishes its ledger write, and the set answers after it. The other pool RPCs stay available.
- While the quarantine is set, every `/api` and `/esplora` request answers 503 with `Content-Type: application/json` and the body `{"error":"consensus-quarantine","message":...}`. This includes all GET routes, the backend bulk POST routes, and `/esplora/block-template`. The only exception is transaction broadcast (`POST /tx` on either dialect). A broadcast only submits a transaction to the mempool, and P2P transaction relay continues. A rejected broadcast can name a missing input or a conflict. Thus it shows some UTXO and mempool state that `/rest/getutxos` withholds. The node accepts that disclosure to keep broadcast working.
- While the quarantine is set, an enabled Core REST gateway (`API-03`) answers every `/rest` request with the same 503 refusal. This holds for GET and POST, on every listener surface. REST is an unauthenticated chain read dialect like Esplora, and `/rest/getutxos` is an economic read. A disabled gateway still answers 404.
- These continue while the quarantine is set: P2P, header sync, block download, block apply, `invalidateblock`, and ZMQ notifications. Authenticated diagnostics such as `getblock`, `getblockheader`, and `getchaintips` also continue.
- ZMQ notifications (`API-04`) are an exemption. The operator turns them on with a `[notifications]` endpoint, and the endpoint configuration does not limit who subscribes. They push only the chain and mempool changes that the node applies or admits. They give no template, produce no block, and answer no request. An external monitor or other subscriber can use them to follow the node while the quarantine is set. A gate would also open gaps in streams that subscribers check by sequence number. No test pins this exemption: `crates/wire/src/zmq.rs` and `crates/node/src/chain_effects.rs` read no quarantine state.
- A quarantine does not prove a consensus fault. The node never follows a reference chain. A restart does not clear a quarantine whose record is written. A quarantine that the node holds in memory only (`unsaved_record`) is lost at restart, so the operator MUST set it again.
- Proof: `handlers::quarantine::tests::quarantine_rpcs_keep_the_first_record_report_it_and_clear_once` checks the RPC rows, the bounds, and `getblockchaininfo`. `handlers::mining::tests::a_quarantine_refusal_is_an_operational_error` checks the `-32603` answer. `quarantine::tests::a_set_returns_only_after_every_clear_guard_is_dropped` checks that a set waits for a held guard. `quarantine::tests::a_set_that_finds_the_node_quarantined_waits_for_every_clear_guard` checks that a second set waits for the held guard too. `mining::tests::a_set_waits_for_a_pool_block_submission_in_progress` and `mining::tests::a_set_waits_for_a_generated_block_submission_in_progress` park a block inside its commit. They check that a set answers only after the block commits. `handlers::pool::tests::a_set_waits_for_a_payout_batch_preparation_in_progress`, `handlers::pool::tests::a_set_waits_for_a_payout_request_export_in_progress`, `handlers::pool::tests::a_set_waits_for_a_payout_receipt_in_progress`, and `handlers::pool::tests::a_set_waits_for_a_payout_cancellation_in_progress` park each payout call in its ledger write. They check the same wait. `pool::tests::a_set_waits_for_the_reconcile_page_in_progress` parks a reconcile page at its ledger commit. It checks the same wait. `mining::tests::consensus_quarantine_refuses_local_production_but_applies_an_operator_block` checks the mining refusals, a block prepared before the set, and operator `submitblock`. `mining::coordination::a_long_poll_parked_before_a_quarantine_is_refused_when_it_wakes` checks that a long poll parked before the set gets the refusal and not a template. `esplora::tests::consensus_quarantine_withholds_chain_reads_on_both_dialects_and_keeps_broadcast` checks the Esplora refusal. `rest::tests::consensus_quarantine_withholds_every_rest_read_and_keeps_a_disabled_gateway_absent` checks the REST refusal. `metrics::tests::consensus_quarantine_gauge_publishes_the_state_at_metrics_start_and_at_each_change` checks the gauge values 0, 1, and 2, at metrics start and after each change. `handlers::quarantine::tests::a_set_with_unclean_text_quarantines_with_cleaned_evidence_and_a_missing_reason_changes_nothing` checks the cleaned text and the refusal of a set without a reason. `handlers::pool::tests::the_payout_flow_is_refused_while_a_consensus_quarantine_is_set` checks the payout refusals. `lifecycle::tests::teardown_writes_a_quarantine_record_that_could_not_be_written_when_the_set_answered` checks the write at teardown.
- Proof gap: no test checks that a guard that starts after a clear keeps a waiting set waiting.

### `API-40`: `getchaintips` status

- Owner: `getchaintips` in `crates/wire/src/handlers/chain.rs`.
- The applied tip is `active`. A tip in an invalid subtree is `invalid`.
- A non-active tip is `valid-fork` when two conditions hold. The node connected it at least once, so its chain transaction count is known. Its branch leaves the applied chain strictly below the applied tip.
- For other tips, the node checks the block body index from the tip to the fork point. If the branch is not empty and every block after the fork point has an indexed body, the node reports `valid-headers`.
- If the body source is absent or a body is missing, the node reports `headers-only`. If the index returns an error, the node returns an RPC error.
- After restart, a side branch can lose its chain transaction count. Until the count is known again, the node reports its status from body availability.
- Proof: `getchaintips_tests::getchaintips_reports_a_connected_side_branch_as_valid_fork_and_an_unconnected_one_as_headers_only` and `getchaintips_tests::a_branch_left_behind_by_a_reorg_is_reported_as_a_valid_fork` check the `valid-fork` status. `getchaintips_tests::a_validated_block_staged_above_the_applied_tip_is_headers_only` checks a block that extends the applied tip without a body source. `getchaintips_distinguishes_a_stored_unvalidated_fork_from_a_branch_with_a_body_gap` checks that a body gap gives `headers-only` and that a complete unvalidated branch gives `valid-headers`.

## RPC differential testing and in-process embedding status

- **Full Core differential suite**: versioned Core response structs, golden fixtures, and differential lanes across all RPC methods are tracked under #78 (open).
- **Typed embedding surface**: direct in-process application API as an alternative to the localhost JSON-RPC daemon boundary is tracked under #145 (open).

## Verification boundaries

Handler tests, authenticated HTTP consumers, and the Core process comparator own separate API boundaries.
Socket cancellation tests do not establish end-to-end Node::shutdown behavior.
The scope limits above remain open; exact cases are registered with their source owners.

## Vocabulary
