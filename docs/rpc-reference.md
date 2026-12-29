# External API Compatibility Reference

<!-- GENERATED FILE - do not edit by hand.
     Source of truth: REGISTRY in crates/wire/src/registry.rs.
     Regenerate: REGEN_RPC_REFERENCE=1 cargo test -p bitcoin-rs-wire --test suite manifest_coverage::regenerate_reference -- --ignored
     The generated_reference_matches_checked_in test fails when this file drifts. -->

Surface contract of bitcoin-rs against Bitcoin Core 31.x.

- **Supported** - differentially verified against the pinned Bitcoin Core reference; requires `reference.differential_harness` in `crates/wire/core-compat.toml`.
- **Deviation** - shipped with a recorded difference from Core; notes cite the source file.
- **Implemented (unverified)** - shipped; not compared against the pinned reference.
- **Extension** - bitcoin-rs-specific surface with no Core counterpart.
- **Disabled** - reserved for parameter-level refusal with a stable error.
- **Unimplemented** - Core surface this node does not expose: JSON-RPC answers `method not found`, REST answers 404.

`since` is the bitcoin-rs version whose surface a row describes; `pending` marks a row whose implementation lands in a later change. Rows naming a cargo feature exist only when that feature is compiled.

Unimplemented-set derivation: audited against the Bitcoin Core v31.0 source command tables (src/rpc/*.cpp, src/wallet/rpc/*.cpp, src/rest.cpp StartREST, src/zmq/zmqpublishnotifier.cpp) - the same registrations Core's `help` output prints. Hidden test/administration commands are intentionally absent.

## JSON-RPC methods

### Deviation

| surface | since | notes |
|---|---|---|
| `getblockchaininfo` | 0.4.0 | Unavailable optional fields are omitted. automatic_pruning and prune_target_size are reported from the prune service target, while signet_challenge remains omitted; pruneheight reflects the backing prune service (crates/wire/src/handlers/chain.rs). |
| `getblock` | 0.4.0 | Verbosity 2 fees and verbosity 3 prevouts use bounded certified undo. Older stale bodies whose receipt is no longer retained omit undo fields; transient history and explicit query budgets may refuse reads. Raw/txid shapes remain; stale block headers omit competing-branch successor links. See docs/contracts/external-api.md#retained-block-inputs. |
| `verifychain` | 0.4.0 | Level 0 reads and decodes every requested non-genesis body and confirms it is the block the header chain names; level 1 also checks proof of work and the consensus-owned context-free body rules (stripped size, coinbase/transaction structure, money ranges, legacy sigops); level 2 also decodes the undo record; levels 3 and 4 run the level-2 checks and do not replay disconnect or reconnect. The answer is false for any damaged block or undo record and for windows this node does not hold (pruned, snapshot-only, unreadable or missing bodies) or skips on process shutdown mid-walk, matching Core's boolean failure for missing history rather than an incomplete-verification error for that case. Cancellation and recovery closure are -1 errors, not false: a triggered request latch answers -1 Block verification interrupted and a chainstate closed for recovery answers -1 Chainstate is unavailable for verification, including a closure that lands mid-walk or over an empty window. One owner serves RPC and startup; startup checks the last six blocks one level stronger, including witness commitments (crates/chain/src/verify.rs). See docs/contracts/external-api.md#block-database-verification. |
| `syncwithvalidationinterfacequeue` | 0.14.0 | Barrier null: Core waits for its validation-interface queue; this node delivers the equivalent chain-transition effects (mempool update, block log, ZMQ publication, mining signal) synchronously inside the commit (crates/node/src/chain_effects.rs), so the call takes the chain-transition mutex and answers once any in-flight transition's followers finish. It is a blocking request under bounded admission; the wait honors the cancellation latch and answers -1 when interrupted. Not fully synchronous: ZMQ effects hand off to the zeromq context's own I/O thread (zmq.publish_sequence enqueues with DONTWAIT), so delivery to subscribers is queued, not awaited. Core's queue also carries mempool TransactionAddedToMempool events, which this node has no queued equivalent for. The background derived-index reconcile loop is not awaited (index reads have their own catch-up fallback). |
| `scantxoutset` | 0.4.0 | Fixed addr/raw and public pkh/wpkh/sh(wpkh)/key-only tr descriptors, including wildcard/multipath expansion. Ranges are inclusive, defaulting to [0,1000] per wildcard path; fixed descriptors validate and ignore ranges. At most 1024 aggregate script expansions before deduplication; private keys, secret-dependent derivation and other forms remain unsupported. Cancellable traversal holds chain-transition exclusion; ancestry and response projection use the retained tip after release. Input, traversal, result and 60-second limits apply (docs/contracts/external-api.md, API-35). |
| `sendrawtransaction` | 0.4.0 | Core 31.1 replacement, modified-fee, cluster and TRUC cases are process-verified in overhaul_process_harness::policy_cases. Exact optimal graph ordering does not emulate Core transient SFL work-budget states. Capacity accounting and generic consensus error details retain the differences in docs/policies/mempool-policy.md; scoped package submission is exposed separately by submitpackage. |
| `testmempoolaccept` | 0.4.0 | Single preview shares committed admission verification. Core 31.1 package shape, dependency, fail-fast and replacement-disallowed cases are process-verified in overhaul_process_harness::policy_cases. Exact graph ordering, capacity behavior and generic error details retain the differences in docs/policies/mempool-policy.md. Scoped package submission is exposed separately by submitpackage. |
| `createrawtransaction` | 0.4.0 | Version is fixed at 2. Omitted or null replaceable defaults to false. Explicit replaceable requires --deprecatedrpc=bip125 or returns -32. Named version is rejected with -8; a fifth positional or args-prefix entry is rejected with -1 after named binding. See docs/contracts/external-api.md#api-02-json-rpc-mechanics-and-the-wallet-free-surface. |
| `combinepsbt` | 0.4.0 | Combines a nonempty array of BIP174 v0 PSBTs for the same unsigned transaction. Only positional parameters are accepted. Inconsistent previous outputs return -32602. The rust-bitcoin combiner reports merge failures as local internal errors (crates/wire/src/handlers/tx.rs). |
| `finalizepsbt` | 0.4.0 | Finalizes BIP174 v0 inputs with Miniscript rather than Core's script solver. Returns the PSBT when extraction is disabled or incomplete. An empty input set is incomplete; malformed PSBTs and inconsistent previous outputs return -32602 (crates/wire/src/handlers/tx.rs). |
| `getmempoolinfo` | 0.4.0 | Policy fields project the enforced MempoolPolicySnapshot: fullrbf is true and cluster bounds are enforced. optimal is always true for exact graph ordering rather than Core background SFL state. usage estimates local structures; usage is the maintained estimate of live entries, and maxmempool bounds that usage as Core does. The rolling minimum fee follows Core eviction/trim bumps and post-block decay, measured against the same usage. See docs/policies/mempool-policy.md. |
| `gettxspendingprevout` | 0.11.0 | Mempool lookup and options follow Core 31.1 without txospenderindex. After named binding, excess positional arguments return Core -1 and missing outputs uses local -32602. Core uses -1 help for no arguments/excess arity and -3 for an outputs hole created by named options; explicit null matches Core -3. Name and collision errors retain Core precedence. See docs/contracts/external-api.md#api-32-gettxspendingprevout-mempool-snapshot. |
| `estimatesmartfee` | 0.4.0 | Uses local confirmation history for the exact target (1 to 1008 blocks) in the shortest matching horizon. ECONOMICAL, UNSET, null and omitted modes require 85% success; CONSERVATIVE requires 95%. Always returns the requested target in blocks. Insufficient history returns an errors array instead of feerate. Rates can differ from Core. See docs/contracts/external-api.md#api-26-estimatesmartfee-parameters-and-esplora-fee-estimates. |
| `getrpcinfo` | 0.4.0 | active_commands lists calls executing through Handler::dispatch (method and elapsed microseconds, oldest first, including this call); unknown or quota-refused methods never register. logpath reports the configured debug log path (crates/wire/src/handlers/util.rs). |
| `getmemoryinfo` | 0.4.0 | mode=mallocinfo is rejected with an invalid-parameter error instead of returning allocator XML (crates/wire/src/handlers/util.rs). The figures are resident set size read from the OS, not Core's locked-pool allocator accounting. |
| `estimaterawfee` | 0.4.0 | Each local short, medium and long horizon rounds the target (1 to 1008 blocks) up to its own scale and applies threshold (0 to 1, default 0.95). Only qualifying horizons appear, with feerate, decay and scale but not Core's pass/fail statistics. Returns {} if none qualify (crates/wire/src/handlers/util.rs). |
| `validateaddress` | 0.4.0 | local_shape (invalid branch): a malformed or wrong-network address is hand-built as Core's sparse {isvalid:false} object because corepc-types models the valid-only fields (address, scriptPubKey, isscript, iswitness) as required and cannot represent that wire shape; valid addresses round-trip the typed v31 contract (crates/wire/src/handlers/util.rs). |
| `getpeerinfo` | 0.4.0 | Pinned v31 shape; aggregate byte totals, negotiated transaction-relay preference, and received minimum_fee_filter are measured, while per-message byte breakdowns report empty maps and last_transaction/last_block/last_inv_sequence report Core's zero-value defaults; unmeasured telemetry (ping times, addr relay stats, starting_height, address_local, mapped_as) is null-omitted; id is the connection's stable process-unique node id, not an array position, serialized at its full unsigned 64-bit width where the pinned v31 type narrows it to u32; anonymous inbound sessions render their tor-inbound-N:0 connection handle as addr (crates/wire/src/handlers/network.rs). |
| `ping` | 0.4.0 | Answers immediately; Core schedules a P2P ping and reports the seen pong (crates/wire/src/handlers/network.rs). |
| `addnode` | 0.4.0 | For add and onetry, omitted or null v2transport follows node policy. False selects v1; true tries v2 with v1 fallback unless the node requires v2. Requesting v2 when disabled or v1 under v2-only policy returns -8. Remove validates the same policy but does not dial (crates/wire/src/handlers/network.rs). |
| `addconnection` | 0.15.0 | Authenticated regtest only. A request reserves one outbound slot through handshake and disconnect, without a persistent pin. Full slots or queue return -34. Unknown connection types return -8 with a short explanation. Banned destinations are refused locally. See docs/contracts/p2p-wire.md. |
| `disconnectnode` | 0.4.0 | Targets handshake-complete sessions only; nodeid is the unsigned 64-bit getpeerinfo id, alone or with an empty address, and reaches anonymous inbound sessions; address alone also accepts the tor-inbound-N:0 handle; address with nodeid is accepted as a conjunction where Core rejects the pair; readiness and selection are atomic under the peer-table lock, so a same-address replacement is never disconnected in place of the named session (crates/wire/src/handlers/network.rs). |
| `getmininginfo` | 0.4.0 | Pinned v30 shape including bits/target and next-block facts. Unset currentblocktx, currentblockweight, and signet_challenge are omitted like Core. |
| `dumptxoutset` | 0.14.0 | Writes an unmodified Core v2 snapshot of the applied tip's UTXO set. Only type latest is served: type is required to be "latest" as in Core 31.1, and rollback snapshots and the options object (rollback, in_memory) are not accepted. The export pins the committed coin snapshot under chain-transition exclusion and releases exclusion before encoding. Request cancellation or node shutdown stops the export with -1 and publishes nothing. The output goes to a fsynced exclusive sibling temporary file and is renamed into place without replacement, then the directory is fsynced; an existing destination (including a named pipe) or a platform without atomic no-replace rename is refused. See API-33 in docs/contracts/external-api.md. |
| `getblockfilter` | 0.14.0 | Optional basic BIP158 filters by block hash. Includes retained filters from previously connected blocks. The worker can recover an observed disconnect from retained body and undo records. A reset or missing history can leave no filter. Waits up to one second for worker publication under blocking admission. Peer ranges remain active-chain only. Enable --blockfilterindex on an unpruned node. See docs/contracts/indexing.md. |
| `getblockfrompeer` | 0.15.0 | Authenticated management only. Requests a missing block on the current header chain ahead of the connected tip from the specified peer. No side branches or pruned-block recovery; prune mode refuses blocks above the applied tip. Returns {} when queued, not when delivered (crates/wire/src/handlers/network.rs). |
| `getchainstates` | 0.12.0 | Reports a single canonical chainstate. Omits Core cache and difficulty fields, and progress without a known target. See API-33. |
| `getdeploymentinfo` | 0.12.0 | Reports actual native activation: CSV/Segwit use historical BIP9 on mainnet/testnet3; Taproot is height-based and testdummy is absent. Regtest activation heights and script flags follow Core 31.1; off-header-chain queries have a 2,000,000-ancestor budget. See docs/contracts/external-api.md#native-deployment-reporting. |
| `getmempoolcluster` | 0.15.0 | Reads the indexed cluster for one mempool txid. Chunks follow this node's mining order, which can differ from Core's history-dependent linearization. Weights include sigop costs. Modified fees use the same signed BTC conversion as getmempoolentry, capped at the signed 64-bit satoshi range. Arity errors return -1 with compact usage instead of full help. |
| `importmempool` | 0.15.0 | Authenticated management only. Takes no arguments. Reads only this node's bounded mempool-snapshot.dat, not a caller-supplied file or Core dump. Rechecks transactions through mempool admission and reports candidates, imported, skipped, limited and timed_out (crates/wire/src/handlers/mempool.rs). |
| `savemempool` | 0.15.0 | Authenticated management only. Takes no arguments. Writes a bounded native snapshot, not a Core dump, at the fixed data-directory location. Returns only the basename mempool-snapshot.dat in filename (crates/wire/src/handlers/mempool.rs). |
| `waitforblock` | 0.13.0 | Durable active-tip waits. Timeout, cancellation, shutdown and recovery closure may return a durable in-progress reorg prefix. Arity errors retain Core -1 with concise usage rather than the full help body. Bounded admission returns -1 when full; wait responses close HTTP keep-alive. See docs/contracts/external-api.md#api-34-active-tip-waits. |
| `waitforblockheight` | 0.13.0 | Durable active-tip waits. Timeout, cancellation, shutdown and recovery closure may return a durable in-progress reorg prefix. Arity errors retain Core -1 with concise usage rather than the full help body. Bounded admission returns -1 when full; wait responses close HTTP keep-alive. See docs/contracts/external-api.md#api-34-active-tip-waits. |
| `waitfornewblock` | 0.13.0 | Durable active-tip waits. Timeout, cancellation, shutdown and recovery closure may return a durable in-progress reorg prefix. Arity errors retain Core -1 with concise usage rather than the full help body. Bounded admission returns -1 when full; wait responses close HTTP keep-alive. See docs/contracts/external-api.md#api-34-active-tip-waits. |
| `help` | 0.15.0 | Lists compiled RPC names alphabetically or shows one command's registry status, declared argument names and notes. This is not Core's categorized usage text or hidden conversion dump. A listed method can still require runtime configuration (crates/wire/src/handlers/util.rs). |
| `logging` | 0.15.0 | Authenticated management only. Queries or changes this process's tracing categories, a subset of Core's. Validates both lists before applying changes, with exclude taking precedence over include. Changes do not persist across restarts (crates/node/src/run/logging.rs). |
| `stop` | 0.14.0 | Answers this node's own status string "bitcoin-rs stopping" and trips the node's single graceful-shutdown latch, the same chainstate latch SIGTERM/SIGINT use. The latch is tripped before the reply is written and delivery is best-effort: the detached rpc connection thread normally writes the reply as teardown lets it finish, but a guaranteed pre-teardown write is not part of the API (docs/contracts/external-api.md API-36). The status string deliberately differs from Core's ("Bitcoin Core stopping", src/rpc/server.cpp): the functional framework discards the stop reply (test_node.py), so no test ever required Core-string equality. Core's hidden numeric wait argument is not honored: any positional argument is refused with Core -1, while a non-empty named object is refused with -32602 (crates/wire/src/handlers/util.rs). |
| `analyzepsbt` | 0.15.0 | Analyzes BIP174 v0 up to 1024 inputs using Miniscript verification and finalization, not Core's script solver. Missing-key and signature hints cover standard key and multisig scripts and native or wrapped P2WSH Miniscript policies. Unverified inputs with a non-default sighash report updater. Size and fee-rate estimates require every input to be verified, finalizable or a supported P2PKH, P2WPKH or P2SH-P2WPKH spend. They omit the policy sigop adjustment. |
| `converttopsbt` | 0.15.0 | Converts a network transaction to BIP174 v0. Signature data must be absent unless permitsigdata is true, which discards it. Honors iswitness. Ambiguous encodings prefer the witness decoder without Core's script sanity tie-break. Uses the local transaction decode budget and parser limits. |
| `createpsbt` | 0.15.0 | Creates a wallet-free BIP174 v0 PSBT with transaction version 1 to 3 (default 2), optional locktime and replaceable (default true), and object or ordered single-key outputs. The native parser rejects duplicate inputs and nonnumeric sequences. Local argument errors can differ from Core. |
| `decodepsbt` | 0.15.0 | Decodes BIP174 v0 with rust-bitcoin, including script, derivation, Taproot and unknown maps. MuSig2 fields remain raw unknown keys. Requires consistent witness and non-witness UTXOs. Invalid encodings use compact errors; native transaction and script projections apply. |
| `decodescript` | 0.12.0 | Wallet-free Core script projection and wrapping. Invalid-curve keys inside complex Miniscript retain an address descriptor fallback instead of Core permissive wsh inference. Missing/extra arguments return compact usage rather than the full Core help body; direct calls enforce the existing 16 MiB RPC hex-input budget. Scoped Core process evidence covers script classes, descriptors, parameters, networks, and shared consumers (crates/wire/src/handlers/util.rs and crates/wire/src/tx_render.rs). |
| `joinpsbts` | 0.15.0 | Joins at least two BIP174 v0 PSBTs. Shuffles inputs and outputs with their maps, rejects duplicate outpoints even with distinct sequences, and clears signatures, final scripts and MuSig2 nonces. Retains global xpub and proprietary maps, rejects conflicting xpub origins and takes the first unknown or proprietary value for each key. |
| `submitpackage` | 0.14.0 | Accepts singletons and child-with-parents packages of up to 25 transactions (404,000 WU). Independent parents must precede the child. Individual admissions can succeed even if the package fails; resident fees do not count toward CPFP. Singletons use single-transaction replacement rules. Only one-parent, one-child (1p1c) packages can replace direct conflicts on either member or an eligible TRUC sibling. Capacity eviction uses indexed chunks and local memory estimates. Rejection details can differ from Core (crates/mempool/src/submit_package.rs). |
| `utxoupdatepsbt` | 0.15.0 | Updates BIP174 v0 from a ready transaction index, mempool, live SegWit coins and matching public Miniscript descriptors. Validates raw() and addr() descriptors without adding metadata from them. Does not wait for index synchronization or sign. Rejects private and unsupported descriptors, conflicting coins and non-default sighash on unfinalized inputs with coins. Limits: 1024 inputs, 16 MiB update budget, 16 KiB per descriptor, 1024 script expansions and 1 MiB of expanded descriptor text. HTTP results allow 16,777,152 Base64 bytes so the compact request {"jsonrpc":"2.0","id":1,"method":"utxoupdatepsbt","params":[""]} fits the 16 MiB body limit with the result in its single string parameter. In-process dispatch allows the full 16 MiB of Base64. |
| `verifymessage` | 0.15.0 | Verifies a Base64 compact Bitcoin Signed Message signature for a P2PKH address on this network. Only the low three bits of the header offset from 27 select the recovery ID and key encoding. Signature mismatches return false; malformed Base64 and non-P2PKH destinations return -3, invalid addresses -5. Arity errors use compact usage instead of Core's full help text (crates/wire/src/handlers/util.rs). |

### Implemented (unverified)

| surface | since | notes |
|---|---|---|
| `getdifficulty` | 0.4.0 |  |
| `getchaintips` | 0.4.0 |  |
| `getchaintxstats` | 0.4.0 |  |
| `getblockcount` | 0.4.0 |  |
| `getblockhash` | 0.4.0 |  |
| `getbestblockhash` | 0.4.0 |  |
| `getblockheader` | 0.4.0 |  |
| `getblockstats` | 0.4.0 |  |
| `gettxoutsetinfo` | 0.4.0 |  |
| `getindexinfo` | 0.4.0 |  |
| `pruneblockchain` | 0.4.0 |  |
| `invalidateblock` | 0.4.0 |  |
| `reconsiderblock` | 0.15.0 |  |
| `getrawtransaction` | 0.4.0 |  |
| `gettxout` | 0.4.0 |  |
| `gettxoutproof` | 0.4.0 |  |
| `verifytxoutproof` | 0.4.0 |  |
| `decoderawtransaction` | 0.4.0 |  |
| `getmempoolentry` | 0.4.0 |  |
| `getrawmempool` | 0.4.0 |  |
| `getmempoolancestors` | 0.4.0 |  |
| `getmempooldescendants` | 0.4.0 |  |
| `uptime` | 0.4.0 |  |
| `getzmqnotifications` | 0.4.0 | Requires the zmq cargo feature and a configured [[notifications.zmq]] TOML endpoint. ZeroMQ is configured only in TOML; see docs/book/src/use/zmq.md. Reports the live socket high-water mark; an endpoint whose topics include `rawblock` and that does not set `hwm` reports 16 for every topic on that socket. |
| `getdescriptorinfo` | 0.4.0 |  |
| `deriveaddresses` | 0.4.0 |  |
| `getnetworkinfo` | 0.4.0 |  |
| `getconnectioncount` | 0.4.0 |  |
| `getnettotals` | 0.4.0 |  |
| `getaddednodeinfo` | 0.4.0 |  |
| `listbanned` | 0.4.0 | Pinned v22 shape; the pre-v22 ban_reason field is replaced by ban_duration and time_remaining. |
| `setban` | 0.4.0 |  |
| `clearbanned` | 0.4.0 |  |
| `setnetworkactive` | 0.4.0 |  |
| `getnodeaddresses` | 0.4.0 |  |
| `getblocktemplate` | 0.4.0 | BIP22/BIP23 template: client must advertise segwit (and signet on signet); signet_challenge on signet, capabilities proposal+longpoll, coinbaseaux.flags empty hex. |
| `submitblock` | 0.4.0 | Decode failures are -22 (Block decode failed). Extra bytes after a complete block and BIP22's dummy second argument are ignored. A header already admitted by submitheader still accepts the body; a previously connected body (scripts-valid), including after a later reorg, is duplicate. |
| `submitheader` | 0.4.0 | See API-13 in docs/contracts/external-api.md for submitheader behavior. |
| `prioritisetransaction` | 0.4.0 | Dummy (params[1]) must be 0 or null; fee_delta is params[2]. Non-zero dummy is Core -8. Pooled dust outputs are -8 except on regtest. See API-23 in docs/contracts/external-api.md for dummy and fee_delta compatibility. |
| `generatetoaddress` | 0.4.0 | Assembles, solves, and submits n blocks paying the given address through the mining coordinator; positional and named (nblocks, address, maxtries) parameter forms are both accepted. Invalid-output behavior is defined in docs/contracts/external-api.md#api-29-generate-invalid-output-text. |
| `generateblock` | 0.4.0 | Assembles and solves one block paying an address or descriptor from the listed mempool txids or raw txs in that order. See the canonical contract: docs/contracts/external-api.md#api-31-generateblock-multipath-ranged-and-expand-errors. |
| `getnetworkhashps` | 0.4.0 | Estimated hashes/s over a caller-chosen lookback ending at a caller-chosen height; default lookback 120, height the applied tip. |
| `getprioritisedtransactions` | 0.4.0 | Projects the mempool's signed fee-delta overlay, including txids not currently pooled. See docs/contracts/external-api.md#api-28-getprioritisedtransactions-modified_fee-is-satoshis for modified_fee units. |

### Extension

| surface | since | notes |
|---|---|---|
| `getblocktweaks` | 0.14.0 | Authenticated management only. Requires the silent-payments build feature and --silent-payments. Reads indexed BIP352 scan material for one applied-chain height or hash. Refuses requests during initial sync, while the index lags, or if the applied tip changes during the read. No wallet discovery or draft HTTP/gRPC compatibility claim. See docs/silent-payments.md. |
| `registerpoolaccount` | 0.14.0 | Authenticated management-only payout-script registration: [account_u64, script_hex]. Changes future batches only and enables public credit-routing login '<decimal account>[.rig]'; miner password is unused. Knowing a login permits contributing credit, not withdrawals or payout-script changes. No mining credential authentication or wallet custody. Requires enabled pool service. |
| `preparepayoutbatch` | 0.14.0 | Management-only: [idempotency_key_hex32, min_payout_sat, max_outputs]. Caller minimum must meet configured payout minimum; output count must not exceed configured ceiling. Durably reserves eligible balances in immutable batch; returns batch status and canonical BRPR request hex, or null when none qualify. Never signs or broadcasts. Answers -32603 and reserves nothing while a consensus quarantine is set. |
| `getpayoutrequest` | 0.14.0 | Management-only: [batch_id_hex32]. Exports ledger BRPR v1 hex for external signing; terminal batches refuse export. Answers -32603 while a consensus quarantine is set. |
| `recordpayoutreceipt` | 0.14.0 | Management-only: [BRPT_hex]. Strict ledger BRPT v1 decoder and record_signed verify recomputed txid, exact payout outputs, allowed change and replacement conflicts. Records receipt only, never broadcasts; no signature-validity or chain-acceptance claim. Answers -32603 and records nothing while a consensus quarantine is set. |
| `getpayoutbatch` | 0.14.0 | Management-only: [batch_id_hex32]. Returns real ledger batch state, recorded transaction ids and observed status; null for unknown batch. No signing, broadcasting or chain-success inference. |
| `cancelpayoutbatch` | 0.14.0 | Management-only: [batch_id_hex32, never_handed_to_signer or signer_revoked]. Operator attests cancellation basis; ledger refuses cancellation after signing. No external signer revocation is performed. Answers -32603 and cancels nothing while a consensus quarantine is set. |
| `getpoolinfo` | 0.14.0 | Management-only: []. PPLNS configuration, durable share count and last twenty audit records read in one bounded snapshot. Inspect individual batches with getpayoutbatch; no unbounded batch enumeration. Does not verify the full audit chain. Disabled pool returns MethodDisabled, not synthetic status. |
| `getpoolrounds` | 0.14.0 | Management-only: [first_round_id, count=100]. Reads monotonic ledger rounds, up to 1000 per call. States reflect hash-keyed chain reconciliation, not submission acknowledgements. |
| `getpoolbalances` | 0.14.0 | Management-only: [account_u64]. Reads one account's available, reserved, paid and deficit satoshis plus payout script. No wallet balance or custody. |
| `getconsensusquarantine` | 0.15.0 | Authenticated JSON-RPC only: []. Reports the consensus quarantine (quarantined, record, unsaved_record, unreadable_record) and the bounded in-memory block rejection record, newest first: at most 64 consensus-invalid or operator-invalidated entries and 32 operational-failure entries, each with hash, height, parent, category, reason text (at most 256 bytes) and time. A quarantine does not prove a consensus fault. See docs/contracts/external-api.md#api-39-consensus-quarantine-surfaces. |
| `setconsensusquarantine` | 0.15.0 | Authenticated JSON-RPC only: [source, reason, blockhash=null, height=null, detail=""]. The node cleans the text: it cuts source to 64 bytes, reason to 512 bytes and detail to 1024 bytes, replaces each control character with a space, and gives an empty source or reason the text unspecified. A blockhash that is not 64 hex digits, or a height above 4294967295, answers -8 and changes nothing. The node is quarantined before the durable record is written. A failed write answers -32603 while the node stays quarantined. When no readable record is on disk, getconsensusquarantine reports unsaved_record, and the node writes the record again at each maintenance tick, at teardown, and at the next set. A set while quarantined keeps the state and answers changed=false, with the first record, or with record=null and unreadable_record after startup found an unreadable record. A set that the node accepts answers only after the work in progress ends. That work is pool block submissions, generated block submissions, payout calls, and pool reconcile pages. This holds also when the node is already quarantined. The wait has no upper bound. Refuses block templates, generated blocks, local pool blocks and the payout flow, and answers Esplora and Core REST reads with 503; P2P, sync, block apply and authenticated diagnostics continue. A restart keeps a written record and loses an unsaved one. |
| `clearconsensusquarantine` | 0.15.0 | Authenticated JSON-RPC only: [reason]. reason is 1 to 512 bytes without control characters and goes to the node log. Moves the durable record aside before the state changes; a clear while no quarantine is set answers changed=false. Changes no chain, index or tip state. |
| `compressrawtransaction` | 0.14.0 | Optional BIP337 compressed-transaction encoding; disabled unless the node starts with --compressed-transactions, which answers -32603 (crates/wire/src/compressed_tx.rs). |
| `decompressrawtransaction` | 0.14.0 | Optional BIP337 compressed-transaction decoding; disabled unless the node starts with --compressed-transactions, which answers -32603 (crates/wire/src/compressed_tx.rs). |
| `getcapabilities` | 0.4.0 | bitcoin-rs reporting of compiled/enabled concrete service capabilities and index lifecycle state (crates/wire/src/handlers/chain.rs, crates/index/src/capabilities.rs). |

### Unimplemented

| surface | since | notes |
|---|---|---|
| `getdescriptoractivity` | n/a | No wallet/scan index to serve it. |
| `loadtxoutset` | n/a | UTXO-only snapshot activation is not supported. |
| `preciousblock` | n/a | No manual block-preference surface. |
| `scanblocks` | n/a | Scanning is not implemented; optional basic filters are available through getblockfilter. |
| `getaddrmaninfo` | n/a | Addrman table stats not exposed. |
| `abortprivatebroadcast` | n/a | Private-broadcast store not implemented. |
| `combinerawtransaction` | n/a | Raw-transaction combination not implemented. |
| `descriptorprocesspsbt` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `fundrawtransaction` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `getprivatebroadcastinfo` | n/a | Private-broadcast store not implemented. |
| `signrawtransactionwithkey` | n/a | Signing requires key material this process never holds. |
| `enumeratesigners` | n/a | No external signer support. |
| `createmultisig` | n/a | No key material (policy). |
| `signmessagewithprivkey` | n/a | Signing requires key material this process never holds. |
| `abandontransaction` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `abortrescan` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `backupwallet` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `bumpfee` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `createwallet` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `createwalletdescriptor` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `encryptwallet` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `getaddressesbylabel` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `getaddressinfo` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `getbalance` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `getbalances` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `gethdkeys` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `getnewaddress` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `getrawchangeaddress` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `getreceivedbyaddress` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `getreceivedbylabel` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `gettransaction` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `getwalletinfo` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `importdescriptors` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `importprunedfunds` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `keypoolrefill` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `listaddressgroupings` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `listdescriptors` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `listlabels` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `listlockunspent` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `listreceivedbyaddress` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `listreceivedbylabel` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `listsinceblock` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `listtransactions` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `listunspent` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `listwalletdir` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `listwallets` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `loadwallet` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `lockunspent` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `migratewallet` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `psbtbumpfee` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `removeprunedfunds` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `rescanblockchain` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `restorewallet` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `send` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `sendall` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `sendmany` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `sendtoaddress` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `setlabel` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `setwalletflag` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `signmessage` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `signrawtransactionwithwallet` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `simulaterawtransaction` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `unloadwallet` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `walletcreatefundedpsbt` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `walletdisplayaddress` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `walletlock` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `walletpassphrase` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `walletpassphrasechange` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |
| `walletprocesspsbt` | n/a | No wallet: this process holds no private-key material (crates/wire/src/lib.rs). |

## REST endpoints

### Deviation

| surface | since | notes |
|---|---|---|
| `/rest/block/` | 0.4.0 | Full transaction projection omits undo fees and prevouts; the shared undo read capability is used by spenttxouts and getblock verbosity 2/3. |
| `/rest/headers/` | 0.4.0 | Legacy /rest/headers/<count>/<hash> path form is accepted and its count takes precedence over the query count; unknown but well-formed block hashes answer an empty 200 rather than 404; query parameters other than count are ignored (crates/wire/src/rest.rs). |
| `/rest/getutxos` | 0.4.0 | GET and bounded canonical binary/hex POST share UTXO and mempool lookup. Intentionally corrects Core 31.1 POST string-length-prefix decoding; rejects mixed inputs, JSON bodies and trailing data. POST limit: 2048 bytes, 15 outpoints. |
| `/rest/deploymentinfo/` | 0.4.0 | Reports actual native activation: CSV/Segwit use historical BIP9 on mainnet/testnet3; Taproot is height-based and testdummy is absent. Regtest activation heights and script flags follow Core 31.1; off-header-chain queries have a 2,000,000-ancestor budget. See docs/contracts/external-api.md#native-deployment-reporting. |
| `/rest/deploymentinfo` | 0.4.0 | Reports actual native activation: CSV/Segwit use historical BIP9 on mainnet/testnet3; Taproot is height-based and testdummy is absent. Regtest activation heights and script flags follow Core 31.1; off-header-chain queries have a 2,000,000-ancestor budget. See docs/contracts/external-api.md#native-deployment-reporting. |
| `/rest/spenttxouts/` | 0.4.0 | Serves retained certified undo in Core bin/hex/json formats. Older uncertified stale rows remain unavailable; transient retained-body absence and resource budgets return retry responses. See docs/contracts/external-api.md#retained-block-inputs. |

### Implemented (unverified)

| surface | since | notes |
|---|---|---|
| `/rest/tx/` | 0.4.0 |  |
| `/rest/block/notxdetails/` | 0.4.0 |  |
| `/rest/blockpart/` | 0.4.0 | bin/hex only; requires offset and size query bounds for the exact byte range, JSON rejected with HTTP 400, matching Core's /rest/blockpart (bitcoin-core/src/rest.cpp rest_block_part). |
| `/rest/chaininfo` | 0.4.0 |  |
| `/rest/mempool/` | 0.4.0 |  |
| `/rest/blockhashbyheight/` | 0.4.0 |  |

### Extension

| surface | since | notes |
|---|---|---|
| `esplora/*` | 0.4.0 | Esplora-compatible indexer HTTP surface at /api on the JSON-RPC listener (crates/wire/src/esplora.rs, docs/contracts/wallet-facing.md). |

## ZMQ topics

### Implemented (unverified)

| surface | since | notes |
|---|---|---|
| `hashblock` | 0.4.0 | Requires the zmq cargo feature and a [[notifications.zmq]] TOML endpoint with the hashblock topic. See docs/book/src/use/zmq.md. |
| `hashtx` | 0.4.0 | Requires the zmq cargo feature and a [[notifications.zmq]] TOML endpoint with the hashtx topic. See docs/book/src/use/zmq.md. |
| `rawblock` | 0.4.0 | Requires the zmq cargo feature and a [[notifications.zmq]] TOML endpoint with the rawblock topic. See docs/book/src/use/zmq.md. |
| `rawtx` | 0.4.0 | Requires the zmq cargo feature and a [[notifications.zmq]] TOML endpoint with the rawtx topic. See docs/book/src/use/zmq.md. |
| `sequence` | 0.4.0 | Requires the zmq cargo feature and a [[notifications.zmq]] TOML endpoint with the sequence topic. See docs/book/src/use/zmq.md. Publishes C/D block events and A/R mempool events; A/R carry reversed txid, the label byte, and the mempool sequence as u64 LE (crates/wire/src/zmq.rs). |

Row counts: Supported 0, Deviation 52, Implemented (unverified) 54, Extension 17, Disabled 0, Unimplemented 69 - total 192.
