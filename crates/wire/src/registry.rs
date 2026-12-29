use alloc::sync::Arc;

use sonic_rs::Value;

use crate::context::Context;
use crate::error::RpcError;
use crate::handlers::{chain, deployment, logging, mempool, mining, network, quarantine, tx, util};
use crate::manifest::{CORE_VERSION, Entry, NO_WALLET, Status, SurfaceKind};

type HandlerFn = fn(&Arc<Context>, &Value) -> Result<Value, RpcError>;

#[derive(Clone, Copy)]
pub(crate) enum Dispatch {
    Immediate(HandlerFn),
    Cancellable(
        fn(
            &Arc<Context>,
            &Value,
            &bitcoin_rs_consensus::latch::LatchReader,
        ) -> Result<Value, RpcError>,
    ),
    LongPoll(
        fn(
            &Arc<Context>,
            &Value,
            &bitcoin_rs_consensus::latch::LatchReader,
        ) -> Result<Value, RpcError>,
    ),
}

pub(crate) struct Row {
    pub entry: Entry,
    pub handler: Option<Dispatch>,
    pub execution: Execution,
    pub arg_names: Option<&'static [&'static str]>,
}

#[derive(Clone, Copy, Default)]
pub(crate) enum Execution {
    #[default]
    Immediate,
    Blocking,
    /// Dispatched with the request latch without a blocking-quota slot.
    Interruptible,
    Scan,
    LongPoll,
}

impl Execution {
    pub(crate) fn is_blocking(self, params: &Value) -> bool {
        use sonic_rs::JsonValueTrait as _;
        match self {
            Self::Immediate | Self::Interruptible => false,
            Self::Blocking => true,
            Self::Scan => {
                params
                    .get(0)
                    .or_else(|| params.get("action"))
                    .or_else(|| params.get("args").and_then(|args| args.get(0)))
                    .and_then(Value::as_str)
                    == Some("start")
            }
            Self::LongPoll => {
                let Some(options) = params.get(0) else {
                    return false;
                };
                if !options.is_object() {
                    return false;
                }
                let mode = options.get("mode");
                let template =
                    mode.is_none_or(|mode| mode.is_null() || mode.as_str() == Some("template"));
                template && options.get("longpollid").is_some_and(Value::is_str)
            }
        }
    }
}

pub(crate) fn blocking_request(request: &Value) -> bool {
    use sonic_rs::JsonValueTrait as _;
    let Some(method) = request.get("method").and_then(Value::as_str) else {
        return false;
    };
    REGISTRY
        .iter()
        .find(|row| row.entry.name == method)
        .is_some_and(|row| {
            let absent = Value::new_null();
            row.execution
                .is_blocking(request.get("params").unwrap_or(&absent))
        })
}

#[cfg(feature = "zmq")]
const ZMQ_NOTIFS_HANDLER: Option<HandlerFn> = Some(util::getzmqnotifications);

#[cfg(not(feature = "zmq"))]
const ZMQ_NOTIFS_HANDLER: Option<HandlerFn> = None;

#[cfg(feature = "silent-payments")]
const BLOCK_TWEAKS_HANDLER: Option<HandlerFn> =
    Some(crate::handlers::silent_payments::getblocktweaks);

#[cfg(not(feature = "silent-payments"))]
const BLOCK_TWEAKS_HANDLER: Option<HandlerFn> = None;

macro_rules! declare_rows {
    (@execution) => { Execution::Immediate };
    (@execution $execution:ident) => { Execution::$execution };
    (@handler $handler:expr, Blocking) => {
        match $handler { Some(handler) => Some(Dispatch::Cancellable(handler)), None => None }
    };
    (@handler $handler:expr, Interruptible) => {
        match $handler { Some(handler) => Some(Dispatch::Cancellable(handler)), None => None }
    };
    (@handler $handler:expr, Scan) => {
        match $handler { Some(handler) => Some(Dispatch::Cancellable(handler)), None => None }
    };
    (@handler $handler:expr, LongPoll) => {
        match $handler { Some(handler) => Some(Dispatch::LongPoll(handler)), None => None }
    };
    (@handler $handler:expr $(, $execution:ident)?) => {
        match $handler { Some(handler) => Some(Dispatch::Immediate(handler)), None => None }
    };
    (@names) => { None };
    (@names [$($names:literal),*]) => { Some(&[$($names),*]) };
    (
        $(
            $name:literal,
            $kind:expr,
            $status:expr,
            $feature:literal,
            $core_version:expr,
            $notes:expr,
            $since:literal,
            $handler:expr $(, $execution:ident)? $(, [$( $arg_names:literal ),*])?;
        )*
    ) => {
        pub(crate) const REGISTRY: &[Row] = &[
            $(Row {
                entry: Entry {
                    name: $name,
                    kind: $kind,
                    status: $status,
                    feature: $feature,
                    core_version: $core_version,
                    notes: $notes,
                    since: $since,
                },
                handler: declare_rows!(@handler $handler $(, $execution)?),
                execution: declare_rows!(@execution $($execution)?),
                arg_names: declare_rows!(@names $([$($arg_names),*])?),
            }),*
        ];

        pub const MANIFEST: &[Entry] = &[
            $(Entry {
                name: $name,
                kind: $kind,
                status: $status,
                feature: $feature,
                core_version: $core_version,
                notes: $notes,
                since: $since,
            }),*
        ];
    };
}

#[cfg(feature = "pool")]
macro_rules! pool_handler {
    ($name:ident) => {
        Some(crate::handlers::pool::$name)
    };
}
#[cfg(not(feature = "pool"))]
macro_rules! pool_handler {
    ($name:ident) => {
        None
    };
}

declare_rows! {
    "getblocktweaks", SurfaceKind::Rpc, Status::Extension, "silent-payments", "", "Authenticated management only. Requires the silent-payments build feature and --silent-payments. Reads indexed BIP352 scan material for one applied-chain height or hash. Refuses requests during initial sync, while the index lags, or if the applied tip changes during the read. No wallet discovery or draft HTTP/gRPC compatibility claim. See docs/silent-payments.md.", "0.14.0", BLOCK_TWEAKS_HANDLER, ["block"];
    "registerpoolaccount", SurfaceKind::Rpc, Status::Extension, "pool", "", "Authenticated management-only payout-script registration: [account_u64, script_hex]. Changes future batches only and enables public credit-routing login '<decimal account>[.rig]'; miner password is unused. Knowing a login permits contributing credit, not withdrawals or payout-script changes. No mining credential authentication or wallet custody. Requires enabled pool service.", "0.14.0", pool_handler!(registerpoolaccount);
    "preparepayoutbatch", SurfaceKind::Rpc, Status::Extension, "pool", "", "Management-only: [idempotency_key_hex32, min_payout_sat, max_outputs]. Caller minimum must meet configured payout minimum; output count must not exceed configured ceiling. Durably reserves eligible balances in immutable batch; returns batch status and canonical BRPR request hex, or null when none qualify. Never signs or broadcasts. Answers -32603 and reserves nothing while a consensus quarantine is set.", "0.14.0", pool_handler!(preparepayoutbatch);
    "getpayoutrequest", SurfaceKind::Rpc, Status::Extension, "pool", "", "Management-only: [batch_id_hex32]. Exports ledger BRPR v1 hex for external signing; terminal batches refuse export. Answers -32603 while a consensus quarantine is set.", "0.14.0", pool_handler!(getpayoutrequest);
    "recordpayoutreceipt", SurfaceKind::Rpc, Status::Extension, "pool", "", "Management-only: [BRPT_hex]. Strict ledger BRPT v1 decoder and record_signed verify recomputed txid, exact payout outputs, allowed change and replacement conflicts. Records receipt only, never broadcasts; no signature-validity or chain-acceptance claim. Answers -32603 and records nothing while a consensus quarantine is set.", "0.14.0", pool_handler!(recordpayoutreceipt);
    "getpayoutbatch", SurfaceKind::Rpc, Status::Extension, "pool", "", "Management-only: [batch_id_hex32]. Returns real ledger batch state, recorded transaction ids and observed status; null for unknown batch. No signing, broadcasting or chain-success inference.", "0.14.0", pool_handler!(getpayoutbatch);
    "cancelpayoutbatch", SurfaceKind::Rpc, Status::Extension, "pool", "", "Management-only: [batch_id_hex32, never_handed_to_signer or signer_revoked]. Operator attests cancellation basis; ledger refuses cancellation after signing. No external signer revocation is performed. Answers -32603 and cancels nothing while a consensus quarantine is set.", "0.14.0", pool_handler!(cancelpayoutbatch);
    "getpoolinfo", SurfaceKind::Rpc, Status::Extension, "pool", "", "Management-only: []. PPLNS configuration, durable share count and last twenty audit records read in one bounded snapshot. Inspect individual batches with getpayoutbatch; no unbounded batch enumeration. Does not verify the full audit chain. Disabled pool returns MethodDisabled, not synthetic status.", "0.14.0", pool_handler!(getpoolinfo);
    "getpoolrounds", SurfaceKind::Rpc, Status::Extension, "pool", "", "Management-only: [first_round_id, count=100]. Reads monotonic ledger rounds, up to 1000 per call. States reflect hash-keyed chain reconciliation, not submission acknowledgements.", "0.14.0", pool_handler!(getpoolrounds);
    "getpoolbalances", SurfaceKind::Rpc, Status::Extension, "pool", "", "Management-only: [account_u64]. Reads one account's available, reserved, paid and deficit satoshis plus payout script. No wallet balance or custody.", "0.14.0", pool_handler!(getpoolbalances);
    "getconsensusquarantine", SurfaceKind::Rpc, Status::Extension, "", "", "Authenticated JSON-RPC only: []. Reports the consensus quarantine (quarantined, record, unsaved_record, unreadable_record) and the bounded in-memory block rejection record, newest first: at most 64 consensus-invalid or operator-invalidated entries and 32 operational-failure entries, each with hash, height, parent, category, reason text (at most 256 bytes) and time. A quarantine does not prove a consensus fault. See docs/contracts/external-api.md#api-39-consensus-quarantine-surfaces.", "0.15.0", Some(quarantine::getconsensusquarantine);
    "setconsensusquarantine", SurfaceKind::Rpc, Status::Extension, "", "", "Authenticated JSON-RPC only: [source, reason, blockhash=null, height=null, detail=\"\"]. The node cleans the text: it cuts source to 64 bytes, reason to 512 bytes and detail to 1024 bytes, replaces each control character with a space, and gives an empty source or reason the text unspecified. A blockhash that is not 64 hex digits, or a height above 4294967295, answers -8 and changes nothing. The node is quarantined before the durable record is written. A failed write answers -32603 while the node stays quarantined. When no readable record is on disk, getconsensusquarantine reports unsaved_record, and the node writes the record again at each maintenance tick, at teardown, and at the next set. A set while quarantined keeps the state and answers changed=false, with the first record, or with record=null and unreadable_record after startup found an unreadable record. A set that the node accepts answers only after the work in progress ends. That work is pool block submissions, generated block submissions, payout calls, and pool reconcile pages. This holds also when the node is already quarantined. The wait has no upper bound. Refuses block templates, generated blocks, local pool blocks and the payout flow, and answers Esplora and Core REST reads with 503; P2P, sync, block apply and authenticated diagnostics continue. A restart keeps a written record and loses an unsaved one.", "0.15.0", Some(quarantine::setconsensusquarantine), ["source", "reason", "blockhash", "height", "detail"];
    "clearconsensusquarantine", SurfaceKind::Rpc, Status::Extension, "", "", "Authenticated JSON-RPC only: [reason]. reason is 1 to 512 bytes without control characters and goes to the node log. Moves the durable record aside before the state changes; a clear while no quarantine is set answers changed=false. Changes no chain, index or tip state.", "0.15.0", Some(quarantine::clearconsensusquarantine), ["reason"];
    "getblockchaininfo", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Unavailable optional fields are omitted. automatic_pruning and prune_target_size are reported from the prune service target, while signet_challenge remains omitted; pruneheight reflects the backing prune service (crates/wire/src/handlers/chain.rs).", "0.4.0", Some(chain::getblockchaininfo);
    "getdifficulty", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "", "0.4.0", Some(chain::getdifficulty);
    "getchaintips", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "", "0.4.0", Some(chain::getchaintips);
    "getchaintxstats", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "", "0.4.0", Some(chain::getchaintxstats);
    "getblockcount", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "", "0.4.0", Some(chain::getblockcount);
    "getblockhash", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "", "0.4.0", Some(chain::getblockhash), ["height"];
    "getbestblockhash", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "", "0.4.0", Some(chain::getbestblockhash);
    "getblockheader", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "", "0.4.0", Some(chain::getblockheader), ["blockhash", "verbose"];
    "getblock", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Verbosity 2 fees and verbosity 3 prevouts use bounded certified undo. Older stale bodies whose receipt is no longer retained omit undo fields; transient history and explicit query budgets may refuse reads. Raw/txid shapes remain; stale block headers omit competing-branch successor links. See docs/contracts/external-api.md#retained-block-inputs.", "0.4.0", Some(chain::getblock), ["blockhash", "verbosity"];
    "getblockstats", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "", "0.4.0", Some(chain::getblockstats);
    "verifychain", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Level 0 reads and decodes every requested non-genesis body and confirms it is the block the header chain names; level 1 also checks proof of work and the consensus-owned context-free body rules (stripped size, coinbase/transaction structure, money ranges, legacy sigops); level 2 also decodes the undo record; levels 3 and 4 run the level-2 checks and do not replay disconnect or reconnect. The answer is false for any damaged block or undo record and for windows this node does not hold (pruned, snapshot-only, unreadable or missing bodies) or skips on process shutdown mid-walk, matching Core's boolean failure for missing history rather than an incomplete-verification error for that case. Cancellation and recovery closure are -1 errors, not false: a triggered request latch answers -1 Block verification interrupted and a chainstate closed for recovery answers -1 Chainstate is unavailable for verification, including a closure that lands mid-walk or over an empty window. One owner serves RPC and startup; startup checks the last six blocks one level stronger, including witness commitments (crates/chain/src/verify.rs). See docs/contracts/external-api.md#block-database-verification.", "0.4.0", Some(chain::verifychain), Blocking;
    "gettxoutsetinfo", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "", "0.4.0", Some(chain::gettxoutsetinfo), Blocking, ["hash_type", "hash_or_height", "use_index"];
    "getindexinfo", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "", "0.4.0", Some(chain::getindexinfo);
    "pruneblockchain", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "", "0.4.0", Some(chain::pruneblockchain);
    "invalidateblock", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "", "0.4.0", Some(chain::invalidateblock), ["blockhash"];
    "reconsiderblock", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "", "0.15.0", Some(chain::reconsiderblock), ["blockhash"];
    "syncwithvalidationinterfacequeue", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Barrier null: Core waits for its validation-interface queue; this node delivers the equivalent chain-transition effects (mempool update, block log, ZMQ publication, mining signal) synchronously inside the commit (crates/node/src/chain_effects.rs), so the call takes the chain-transition mutex and answers once any in-flight transition's followers finish. It is a blocking request under bounded admission; the wait honors the cancellation latch and answers -1 when interrupted. Not fully synchronous: ZMQ effects hand off to the zeromq context's own I/O thread (zmq.publish_sequence enqueues with DONTWAIT), so delivery to subscribers is queued, not awaited. Core's queue also carries mempool TransactionAddedToMempool events, which this node has no queued equivalent for. The background derived-index reconcile loop is not awaited (index reads have their own catch-up fallback).", "0.14.0", Some(chain::syncwithvalidationinterfacequeue), Blocking;
    "scantxoutset", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Fixed addr/raw and public pkh/wpkh/sh(wpkh)/key-only tr descriptors, including wildcard/multipath expansion. Ranges are inclusive, defaulting to [0,1000] per wildcard path; fixed descriptors validate and ignore ranges. At most 1024 aggregate script expansions before deduplication; private keys, secret-dependent derivation and other forms remain unsupported. Cancellable traversal holds chain-transition exclusion; ancestry and response projection use the retained tip after release. Input, traversal, result and 60-second limits apply (docs/contracts/external-api.md, API-35).", "0.4.0", Some(chain::scantxoutset), Scan, ["action", "scanobjects"];
    "getrawtransaction", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "", "0.4.0", Some(tx::getrawtransaction), ["txid", "verbosity|verbose", "blockhash"];
    "gettxout", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "", "0.4.0", Some(tx::gettxout), ["txid", "n", "include_mempool"];
    "gettxoutproof", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "", "0.4.0", Some(tx::gettxoutproof), Interruptible, ["txids", "blockhash"];
    "verifytxoutproof", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "", "0.4.0", Some(tx::verifytxoutproof), ["proof"];
    "sendrawtransaction", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Core 31.1 replacement, modified-fee, cluster and TRUC cases are process-verified in overhaul_process_harness::policy_cases. Exact optimal graph ordering does not emulate Core transient SFL work-budget states. Capacity accounting and generic consensus error details retain the differences in docs/policies/mempool-policy.md; scoped package submission is exposed separately by submitpackage.", "0.4.0", Some(tx::sendrawtransaction), ["hexstring", "maxfeerate", "maxburnamount"];
    "testmempoolaccept", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Single preview shares committed admission verification. Core 31.1 package shape, dependency, fail-fast and replacement-disallowed cases are process-verified in overhaul_process_harness::policy_cases. Exact graph ordering, capacity behavior and generic error details retain the differences in docs/policies/mempool-policy.md. Scoped package submission is exposed separately by submitpackage.", "0.4.0", Some(tx::testmempoolaccept), ["rawtxs", "maxfeerate"];
    "decoderawtransaction", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "", "0.4.0", Some(tx::decoderawtransaction), Interruptible, ["hexstring"];
    "compressrawtransaction", SurfaceKind::Rpc, Status::Extension, "", "", "Optional BIP337 compressed-transaction encoding; disabled unless the node starts with --compressed-transactions, which answers -32603 (crates/wire/src/compressed_tx.rs).", "0.14.0", Some(tx::compressrawtransaction), Blocking, ["hexstring", "compress_outpoints"];
    "decompressrawtransaction", SurfaceKind::Rpc, Status::Extension, "", "", "Optional BIP337 compressed-transaction decoding; disabled unless the node starts with --compressed-transactions, which answers -32603 (crates/wire/src/compressed_tx.rs).", "0.14.0", Some(tx::decompressrawtransaction), Blocking, ["hexstring"];
    "createrawtransaction", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Version is fixed at 2. Omitted or null replaceable defaults to false. Explicit replaceable requires --deprecatedrpc=bip125 or returns -32. Named version is rejected with -8; a fifth positional or args-prefix entry is rejected with -1 after named binding. See docs/contracts/external-api.md#api-02-json-rpc-mechanics-and-the-wallet-free-surface.", "0.4.0", Some(tx::createrawtransaction), ["inputs", "outputs", "locktime", "replaceable"];
    "combinepsbt", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Combines a nonempty array of BIP174 v0 PSBTs for the same unsigned transaction. Only positional parameters are accepted. Inconsistent previous outputs return -32602. The rust-bitcoin combiner reports merge failures as local internal errors (crates/wire/src/handlers/tx.rs).", "0.4.0", Some(tx::combinepsbt);
    "finalizepsbt", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Finalizes BIP174 v0 inputs with Miniscript rather than Core's script solver. Returns the PSBT when extraction is disabled or incomplete. An empty input set is incomplete; malformed PSBTs and inconsistent previous outputs return -32602 (crates/wire/src/handlers/tx.rs).", "0.4.0", Some(tx::finalizepsbt), ["psbt", "extract"];
    "getmempoolinfo", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Policy fields project the enforced MempoolPolicySnapshot: fullrbf is true and cluster bounds are enforced. optimal is always true for exact graph ordering rather than Core background SFL state. usage estimates local structures; usage is the maintained estimate of live entries, and maxmempool bounds that usage as Core does. The rolling minimum fee follows Core eviction/trim bumps and post-block decay, measured against the same usage. See docs/policies/mempool-policy.md.", "0.4.0", Some(mempool::getmempoolinfo);
    "getmempoolentry", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "", "0.4.0", Some(mempool::getmempoolentry);
    "gettxspendingprevout", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Mempool lookup and options follow Core 31.1 without txospenderindex. After named binding, excess positional arguments return Core -1 and missing outputs uses local -32602. Core uses -1 help for no arguments/excess arity and -3 for an outputs hole created by named options; explicit null matches Core -3. Name and collision errors retain Core precedence. See docs/contracts/external-api.md#api-32-gettxspendingprevout-mempool-snapshot.", "0.11.0", Some(mempool::gettxspendingprevout);
    "getrawmempool", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "", "0.4.0", Some(mempool::getrawmempool), ["verbose", "mempool_sequence"];
    "getmempoolancestors", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "", "0.4.0", Some(mempool::getmempoolancestors), ["txid", "verbose"];
    "getmempooldescendants", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "", "0.4.0", Some(mempool::getmempooldescendants), ["txid", "verbose"];
    "estimatesmartfee", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Uses local confirmation history for the exact target (1 to 1008 blocks) in the shortest matching horizon. ECONOMICAL, UNSET, null and omitted modes require 85% success; CONSERVATIVE requires 95%. Always returns the requested target in blocks. Insufficient history returns an errors array instead of feerate. Rates can differ from Core. See docs/contracts/external-api.md#api-26-estimatesmartfee-parameters-and-esplora-fee-estimates.", "0.4.0", Some(util::estimatesmartfee), ["conf_target", "estimate_mode"];
    "uptime", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "", "0.4.0", Some(util::uptime);
    "getrpcinfo", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "active_commands lists calls executing through Handler::dispatch (method and elapsed microseconds, oldest first, including this call); unknown or quota-refused methods never register. logpath reports the configured debug log path (crates/wire/src/handlers/util.rs).", "0.4.0", Some(util::getrpcinfo);
    "getmemoryinfo", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "mode=mallocinfo is rejected with an invalid-parameter error instead of returning allocator XML (crates/wire/src/handlers/util.rs). The figures are resident set size read from the OS, not Core's locked-pool allocator accounting.", "0.4.0", Some(util::getmemoryinfo);
    "estimaterawfee", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Each local short, medium and long horizon rounds the target (1 to 1008 blocks) up to its own scale and applies threshold (0 to 1, default 0.95). Only qualifying horizons appear, with feerate, decay and scale but not Core's pass/fail statistics. Returns {} if none qualify (crates/wire/src/handlers/util.rs).", "0.4.0", Some(util::estimaterawfee), ["conf_target", "threshold"];
    "getzmqnotifications", SurfaceKind::Rpc, Status::ImplementedUnverified, "zmq", CORE_VERSION, "Requires the zmq cargo feature and a configured [[notifications.zmq]] TOML endpoint. ZeroMQ is configured only in TOML; see docs/book/src/use/zmq.md. Reports the live socket high-water mark; an endpoint whose topics include `rawblock` and that does not set `hwm` reports 16 for every topic on that socket.", "0.4.0", ZMQ_NOTIFS_HANDLER;
    "validateaddress", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "local_shape (invalid branch): a malformed or wrong-network address is hand-built as Core's sparse {isvalid:false} object because corepc-types models the valid-only fields (address, scriptPubKey, isscript, iswitness) as required and cannot represent that wire shape; valid addresses round-trip the typed v31 contract (crates/wire/src/handlers/util.rs).", "0.4.0", Some(util::validateaddress);
    "getdescriptorinfo", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "", "0.4.0", Some(util::getdescriptorinfo), ["descriptor"];
    "deriveaddresses", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "", "0.4.0", Some(util::deriveaddresses), ["descriptor", "range"];
    "getnetworkinfo", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "", "0.4.0", Some(network::getnetworkinfo);
    "getpeerinfo", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Pinned v31 shape; aggregate byte totals, negotiated transaction-relay preference, and received minimum_fee_filter are measured, while per-message byte breakdowns report empty maps and last_transaction/last_block/last_inv_sequence report Core's zero-value defaults; unmeasured telemetry (ping times, addr relay stats, starting_height, address_local, mapped_as) is null-omitted; id is the connection's stable process-unique node id, not an array position, serialized at its full unsigned 64-bit width where the pinned v31 type narrows it to u32; anonymous inbound sessions render their tor-inbound-N:0 connection handle as addr (crates/wire/src/handlers/network.rs).", "0.4.0", Some(network::getpeerinfo);
    "ping", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Answers immediately; Core schedules a P2P ping and reports the seen pong (crates/wire/src/handlers/network.rs).", "0.4.0", Some(network::ping);
    "addnode", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "For add and onetry, omitted or null v2transport follows node policy. False selects v1; true tries v2 with v1 fallback unless the node requires v2. Requesting v2 when disabled or v1 under v2-only policy returns -8. Remove validates the same policy but does not dial (crates/wire/src/handlers/network.rs).", "0.4.0", Some(network::addnode), ["node", "command", "v2transport"];
    "addconnection", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Authenticated regtest only. A request reserves one outbound slot through handshake and disconnect, without a persistent pin. Full slots or queue return -34. Unknown connection types return -8 with a short explanation. Banned destinations are refused locally. See docs/contracts/p2p-wire.md.", "0.15.0", Some(network::addconnection), ["address", "connection_type", "v2transport"];
    "disconnectnode", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Targets handshake-complete sessions only; nodeid is the unsigned 64-bit getpeerinfo id, alone or with an empty address, and reaches anonymous inbound sessions; address alone also accepts the tor-inbound-N:0 handle; address with nodeid is accepted as a conjunction where Core rejects the pair; readiness and selection are atomic under the peer-table lock, so a same-address replacement is never disconnected in place of the named session (crates/wire/src/handlers/network.rs).", "0.4.0", Some(network::disconnectnode), ["address", "nodeid"];
    "getconnectioncount", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "", "0.4.0", Some(network::getconnectioncount);
    "getnettotals", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "", "0.4.0", Some(network::getnettotals);
    "getaddednodeinfo", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "", "0.4.0", Some(network::getaddednodeinfo), ["node"];
    "listbanned", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "Pinned v22 shape; the pre-v22 ban_reason field is replaced by ban_duration and time_remaining.", "0.4.0", Some(network::listbanned);
    "setban", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "", "0.4.0", Some(network::setban), ["subnet", "command", "bantime", "absolute"];
    "clearbanned", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "", "0.4.0", Some(network::clearbanned);
    "setnetworkactive", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "", "0.4.0", Some(network::setnetworkactive);
    "getnodeaddresses", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "", "0.4.0", Some(network::getnodeaddresses), ["count", "network"];
    "getblocktemplate", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "BIP22/BIP23 template: client must advertise segwit (and signet on signet); signet_challenge on signet, capabilities proposal+longpoll, coinbaseaux.flags empty hex.", "0.4.0", Some(mining::getblocktemplate), LongPoll;
    "getmininginfo", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Pinned v30 shape including bits/target and next-block facts. Unset currentblocktx, currentblockweight, and signet_challenge are omitted like Core.", "0.4.0", Some(mining::getmininginfo);
    "submitblock", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "Decode failures are -22 (Block decode failed). Extra bytes after a complete block and BIP22's dummy second argument are ignored. A header already admitted by submitheader still accepts the body; a previously connected body (scripts-valid), including after a later reorg, is duplicate.", "0.4.0", Some(mining::submitblock);
    "submitheader", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "See API-13 in docs/contracts/external-api.md for submitheader behavior.", "0.4.0", Some(mining::submitheader);
    "prioritisetransaction", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "Dummy (params[1]) must be 0 or null; fee_delta is params[2]. Non-zero dummy is Core -8. Pooled dust outputs are -8 except on regtest. See API-23 in docs/contracts/external-api.md for dummy and fee_delta compatibility.", "0.4.0", Some(mining::prioritisetransaction);
    "generatetoaddress", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "Assembles, solves, and submits n blocks paying the given address through the mining coordinator; positional and named (nblocks, address, maxtries) parameter forms are both accepted. Invalid-output behavior is defined in docs/contracts/external-api.md#api-29-generate-invalid-output-text.", "0.4.0", Some(mining::generatetoaddress), ["nblocks", "address", "maxtries"];
    "generateblock", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "Assembles and solves one block paying an address or descriptor from the listed mempool txids or raw txs in that order. See the canonical contract: docs/contracts/external-api.md#api-31-generateblock-multipath-ranged-and-expand-errors.", "0.4.0", Some(mining::generateblock), ["output", "transactions", "submit"];
    "getnetworkhashps", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "Estimated hashes/s over a caller-chosen lookback ending at a caller-chosen height; default lookback 120, height the applied tip.", "0.4.0", Some(mining::getnetworkhashps);
    "getprioritisedtransactions", SurfaceKind::Rpc, Status::ImplementedUnverified, "", CORE_VERSION, "Projects the mempool's signed fee-delta overlay, including txids not currently pooled. See docs/contracts/external-api.md#api-28-getprioritisedtransactions-modified_fee-is-satoshis for modified_fee units.", "0.4.0", Some(mining::getprioritisedtransactions);

    "getcapabilities", SurfaceKind::Rpc, Status::Extension, "", CORE_VERSION, "bitcoin-rs reporting of compiled/enabled concrete service capabilities and index lifecycle state (crates/wire/src/handlers/chain.rs, crates/index/src/capabilities.rs).", "0.4.0", Some(chain::getcapabilities);

    "dumptxoutset", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Writes an unmodified Core v2 snapshot of the applied tip's UTXO set. Only type latest is served: type is required to be \"latest\" as in Core 31.1, and rollback snapshots and the options object (rollback, in_memory) are not accepted. The export pins the committed coin snapshot under chain-transition exclusion and releases exclusion before encoding. Request cancellation or node shutdown stops the export with -1 and publishes nothing. The output goes to a fsynced exclusive sibling temporary file and is renamed into place without replacement, then the directory is fsynced; an existing destination (including a named pipe) or a platform without atomic no-replace rename is refused. See API-33 in docs/contracts/external-api.md.", "0.14.0", Some(chain::dumptxoutset), Blocking, ["path", "type"];
    "getblockfilter", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Optional basic BIP158 filters by block hash. Includes retained filters from previously connected blocks. The worker can recover an observed disconnect from retained body and undo records. A reset or missing history can leave no filter. Waits up to one second for worker publication under blocking admission. Peer ranges remain active-chain only. Enable --blockfilterindex on an unpruned node. See docs/contracts/indexing.md.", "0.14.0", Some(chain::getblockfilter), Blocking, ["blockhash", "filtertype"];
    "getblockfrompeer", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Authenticated management only. Requests a missing block on the current header chain ahead of the connected tip from the specified peer. No side branches or pruned-block recovery; prune mode refuses blocks above the applied tip. Returns {} when queued, not when delivered (crates/wire/src/handlers/network.rs).", "0.15.0", Some(network::getblockfrompeer), ["blockhash", "peer_id"];
    "getchainstates", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Reports a single canonical chainstate. Omits Core cache and difficulty fields, and progress without a known target. See API-33.", "0.12.0", Some(chain::getchainstates);
    "getdeploymentinfo", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Reports actual native activation: CSV/Segwit use historical BIP9 on mainnet/testnet3; Taproot is height-based and testdummy is absent. Regtest activation heights and script flags follow Core 31.1; off-header-chain queries have a 2,000,000-ancestor budget. See docs/contracts/external-api.md#native-deployment-reporting.", "0.12.0", Some(deployment::getdeploymentinfo), ["blockhash"];
    "getdescriptoractivity", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, "No wallet/scan index to serve it.", "n/a", None;
    "getmempoolcluster", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Reads the indexed cluster for one mempool txid. Chunks follow this node's mining order, which can differ from Core's history-dependent linearization. Weights include sigop costs. Modified fees use the same signed BTC conversion as getmempoolentry, capped at the signed 64-bit satoshi range. Arity errors return -1 with compact usage instead of full help.", "0.15.0", Some(mempool::getmempoolcluster), ["txid"];
    "importmempool", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Authenticated management only. Takes no arguments. Reads only this node's bounded mempool-snapshot.dat, not a caller-supplied file or Core dump. Rechecks transactions through mempool admission and reports candidates, imported, skipped, limited and timed_out (crates/wire/src/handlers/mempool.rs).", "0.15.0", Some(mempool::importmempool), Blocking, [];
    "loadtxoutset", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, "UTXO-only snapshot activation is not supported.", "n/a", None;
    "preciousblock", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, "No manual block-preference surface.", "n/a", None;
    "savemempool", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Authenticated management only. Takes no arguments. Writes a bounded native snapshot, not a Core dump, at the fixed data-directory location. Returns only the basename mempool-snapshot.dat in filename (crates/wire/src/handlers/mempool.rs).", "0.15.0", Some(mempool::savemempool), Blocking, [];
    "scanblocks", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, "Scanning is not implemented; optional basic filters are available through getblockfilter.", "n/a", None;
    "waitforblock", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Durable active-tip waits. Timeout, cancellation, shutdown and recovery closure may return a durable in-progress reorg prefix. Arity errors retain Core -1 with concise usage rather than the full help body. Bounded admission returns -1 when full; wait responses close HTTP keep-alive. See docs/contracts/external-api.md#api-34-active-tip-waits.", "0.13.0", Some(crate::handlers::wait::waitforblock), Blocking, ["blockhash", "timeout"];
    "waitforblockheight", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Durable active-tip waits. Timeout, cancellation, shutdown and recovery closure may return a durable in-progress reorg prefix. Arity errors retain Core -1 with concise usage rather than the full help body. Bounded admission returns -1 when full; wait responses close HTTP keep-alive. See docs/contracts/external-api.md#api-34-active-tip-waits.", "0.13.0", Some(crate::handlers::wait::waitforblockheight), Blocking, ["height", "timeout"];
    "waitfornewblock", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Durable active-tip waits. Timeout, cancellation, shutdown and recovery closure may return a durable in-progress reorg prefix. Arity errors retain Core -1 with concise usage rather than the full help body. Bounded admission returns -1 when full; wait responses close HTTP keep-alive. See docs/contracts/external-api.md#api-34-active-tip-waits.", "0.13.0", Some(crate::handlers::wait::waitfornewblock), Blocking, ["timeout", "current_tip"];
    "help", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Lists compiled RPC names alphabetically or shows one command's registry status, declared argument names and notes. This is not Core's categorized usage text or hidden conversion dump. A listed method can still require runtime configuration (crates/wire/src/handlers/util.rs).", "0.15.0", Some(util::help), ["command"];
    "logging", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Authenticated management only. Queries or changes this process's tracing categories, a subset of Core's. Validates both lists before applying changes, with exclude taking precedence over include. Changes do not persist across restarts (crates/node/src/run/logging.rs).", "0.15.0", Some(logging::logging), ["include", "exclude"];
    "stop", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Answers this node's own status string \"bitcoin-rs stopping\" and trips the node's single graceful-shutdown latch, the same chainstate latch SIGTERM/SIGINT use. The latch is tripped before the reply is written and delivery is best-effort: the detached rpc connection thread normally writes the reply as teardown lets it finish, but a guaranteed pre-teardown write is not part of the API (docs/contracts/external-api.md API-36). The status string deliberately differs from Core's (\"Bitcoin Core stopping\", src/rpc/server.cpp): the functional framework discards the stop reply (test_node.py), so no test ever required Core-string equality. Core's hidden numeric wait argument is not honored: any positional argument is refused with Core -1, while a non-empty named object is refused with -32602 (crates/wire/src/handlers/util.rs).", "0.14.0", Some(util::stop);

    "getaddrmaninfo", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, "Addrman table stats not exposed.", "n/a", None;
    "abortprivatebroadcast", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, "Private-broadcast store not implemented.", "n/a", None;
    "analyzepsbt", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Analyzes BIP174 v0 up to 1024 inputs using Miniscript verification and finalization, not Core's script solver. Missing-key and signature hints cover standard key and multisig scripts and native or wrapped P2WSH Miniscript policies. Unverified inputs with a non-default sighash report updater. Size and fee-rate estimates require every input to be verified, finalizable or a supported P2PKH, P2WPKH or P2SH-P2WPKH spend. They omit the policy sigop adjustment.", "0.15.0", Some(tx::psbt::analysis::analyzepsbt), ["psbt"];
    "combinerawtransaction", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, "Raw-transaction combination not implemented.", "n/a", None;
    "converttopsbt", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Converts a network transaction to BIP174 v0. Signature data must be absent unless permitsigdata is true, which discards it. Honors iswitness. Ambiguous encodings prefer the witness decoder without Core's script sanity tie-break. Uses the local transaction decode budget and parser limits.", "0.15.0", Some(tx::psbt::converttopsbt), ["hexstring", "permitsigdata", "iswitness"];
    "createpsbt", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Creates a wallet-free BIP174 v0 PSBT with transaction version 1 to 3 (default 2), optional locktime and replaceable (default true), and object or ordered single-key outputs. The native parser rejects duplicate inputs and nonnumeric sequences. Local argument errors can differ from Core.", "0.15.0", Some(tx::psbt::createpsbt), ["inputs", "outputs", "locktime", "replaceable", "version"];
    "decodepsbt", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Decodes BIP174 v0 with rust-bitcoin, including script, derivation, Taproot and unknown maps. MuSig2 fields remain raw unknown keys. Requires consistent witness and non-witness UTXOs. Invalid encodings use compact errors; native transaction and script projections apply.", "0.15.0", Some(tx::psbt::decode::decodepsbt), ["psbt"];
    "decodescript", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Wallet-free Core script projection and wrapping. Invalid-curve keys inside complex Miniscript retain an address descriptor fallback instead of Core permissive wsh inference. Missing/extra arguments return compact usage rather than the full Core help body; direct calls enforce the existing 16 MiB RPC hex-input budget. Scoped Core process evidence covers script classes, descriptors, parameters, networks, and shared consumers (crates/wire/src/handlers/util.rs and crates/wire/src/tx_render.rs).", "0.12.0", Some(util::decodescript), ["hexstring"];
    "descriptorprocesspsbt", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "fundrawtransaction", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "getprivatebroadcastinfo", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, "Private-broadcast store not implemented.", "n/a", None;
    "joinpsbts", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Joins at least two BIP174 v0 PSBTs. Shuffles inputs and outputs with their maps, rejects duplicate outpoints even with distinct sequences, and clears signatures, final scripts and MuSig2 nonces. Retains global xpub and proprietary maps, rejects conflicting xpub origins and takes the first unknown or proprietary value for each key.", "0.15.0", Some(tx::psbt::joinpsbts), ["txs"];
    "signrawtransactionwithkey", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, "Signing requires key material this process never holds.", "n/a", None;
    "submitpackage", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Accepts singletons and child-with-parents packages of up to 25 transactions (404,000 WU). Independent parents must precede the child. Individual admissions can succeed even if the package fails; resident fees do not count toward CPFP. Singletons use single-transaction replacement rules. Only one-parent, one-child (1p1c) packages can replace direct conflicts on either member or an eligible TRUC sibling. Capacity eviction uses indexed chunks and local memory estimates. Rejection details can differ from Core (crates/mempool/src/submit_package.rs).", "0.14.0", Some(tx::submit_package::submitpackage), ["package", "maxfeerate", "maxburnamount"];
    "utxoupdatepsbt", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Updates BIP174 v0 from a ready transaction index, mempool, live SegWit coins and matching public Miniscript descriptors. Validates raw() and addr() descriptors without adding metadata from them. Does not wait for index synchronization or sign. Rejects private and unsupported descriptors, conflicting coins and non-default sighash on unfinalized inputs with coins. Limits: 1024 inputs, 16 MiB update budget, 16 KiB per descriptor, 1024 script expansions and 1 MiB of expanded descriptor text. HTTP results allow 16,777,152 Base64 bytes so the compact request {\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"utxoupdatepsbt\",\"params\":[\"\"]} fits the 16 MiB body limit with the result in its single string parameter. In-process dispatch allows the full 16 MiB of Base64.", "0.15.0", Some(tx::psbt::update::utxoupdatepsbt), Blocking, ["psbt", "descriptors"];
    "enumeratesigners", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, "No external signer support.", "n/a", None;
    "createmultisig", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, "No key material (policy).", "n/a", None;
    "signmessagewithprivkey", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, "Signing requires key material this process never holds.", "n/a", None;
    "verifymessage", SurfaceKind::Rpc, Status::Deviation, "", CORE_VERSION, "Verifies a Base64 compact Bitcoin Signed Message signature for a P2PKH address on this network. Only the low three bits of the header offset from 27 select the recovery ID and key encoding. Signature mismatches return false; malformed Base64 and non-P2PKH destinations return -3, invalid addresses -5. Arity errors use compact usage instead of Core's full help text (crates/wire/src/handlers/util.rs).", "0.15.0", Some(util::verifymessage), ["address", "signature", "message"];

    "abandontransaction", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "abortrescan", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "backupwallet", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "bumpfee", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "createwallet", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "createwalletdescriptor", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "encryptwallet", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "getaddressesbylabel", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "getaddressinfo", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "getbalance", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "getbalances", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "gethdkeys", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "getnewaddress", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "getrawchangeaddress", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "getreceivedbyaddress", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "getreceivedbylabel", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "gettransaction", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "getwalletinfo", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "importdescriptors", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "importprunedfunds", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "keypoolrefill", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "listaddressgroupings", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "listdescriptors", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "listlabels", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "listlockunspent", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "listreceivedbyaddress", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "listreceivedbylabel", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "listsinceblock", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "listtransactions", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "listunspent", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "listwalletdir", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "listwallets", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "loadwallet", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "lockunspent", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "migratewallet", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "psbtbumpfee", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "removeprunedfunds", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "rescanblockchain", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "restorewallet", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "send", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "sendall", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "sendmany", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "sendtoaddress", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "setlabel", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "setwalletflag", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "signmessage", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "signrawtransactionwithwallet", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "simulaterawtransaction", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "unloadwallet", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "walletcreatefundedpsbt", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "walletdisplayaddress", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "walletlock", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "walletpassphrase", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "walletpassphrasechange", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;
    "walletprocesspsbt", SurfaceKind::Rpc, Status::Unimplemented, "", CORE_VERSION, NO_WALLET, "n/a", None;

    "/rest/tx/", SurfaceKind::Rest, Status::ImplementedUnverified, "", CORE_VERSION, "", "0.4.0", None;
    "/rest/block/notxdetails/", SurfaceKind::Rest, Status::ImplementedUnverified, "", CORE_VERSION, "", "0.4.0", None;
    "/rest/block/", SurfaceKind::Rest, Status::Deviation, "", CORE_VERSION, "Full transaction projection omits undo fees and prevouts; the shared undo read capability is used by spenttxouts and getblock verbosity 2/3.", "0.4.0", None;
    "/rest/blockpart/", SurfaceKind::Rest, Status::ImplementedUnverified, "", CORE_VERSION, "bin/hex only; requires offset and size query bounds for the exact byte range, JSON rejected with HTTP 400, matching Core's /rest/blockpart (bitcoin-core/src/rest.cpp rest_block_part).", "0.4.0", None;
    "/rest/chaininfo", SurfaceKind::Rest, Status::ImplementedUnverified, "", CORE_VERSION, "", "0.4.0", None;
    "/rest/mempool/", SurfaceKind::Rest, Status::ImplementedUnverified, "", CORE_VERSION, "", "0.4.0", None;
    "/rest/headers/", SurfaceKind::Rest, Status::Deviation, "", CORE_VERSION, "Legacy /rest/headers/<count>/<hash> path form is accepted and its count takes precedence over the query count; unknown but well-formed block hashes answer an empty 200 rather than 404; query parameters other than count are ignored (crates/wire/src/rest.rs).", "0.4.0", None;
    "/rest/getutxos", SurfaceKind::Rest, Status::Deviation, "", CORE_VERSION, "GET and bounded canonical binary/hex POST share UTXO and mempool lookup. Intentionally corrects Core 31.1 POST string-length-prefix decoding; rejects mixed inputs, JSON bodies and trailing data. POST limit: 2048 bytes, 15 outpoints.", "0.4.0", None;
    "/rest/deploymentinfo/", SurfaceKind::Rest, Status::Deviation, "", CORE_VERSION, "Reports actual native activation: CSV/Segwit use historical BIP9 on mainnet/testnet3; Taproot is height-based and testdummy is absent. Regtest activation heights and script flags follow Core 31.1; off-header-chain queries have a 2,000,000-ancestor budget. See docs/contracts/external-api.md#native-deployment-reporting.", "0.4.0", None;
    "/rest/deploymentinfo", SurfaceKind::Rest, Status::Deviation, "", CORE_VERSION, "Reports actual native activation: CSV/Segwit use historical BIP9 on mainnet/testnet3; Taproot is height-based and testdummy is absent. Regtest activation heights and script flags follow Core 31.1; off-header-chain queries have a 2,000,000-ancestor budget. See docs/contracts/external-api.md#native-deployment-reporting.", "0.4.0", None;
    "/rest/blockhashbyheight/", SurfaceKind::Rest, Status::ImplementedUnverified, "", CORE_VERSION, "", "0.4.0", None;
    "/rest/spenttxouts/", SurfaceKind::Rest, Status::Deviation, "", CORE_VERSION, "Serves retained certified undo in Core bin/hex/json formats. Older uncertified stale rows remain unavailable; transient retained-body absence and resource budgets return retry responses. See docs/contracts/external-api.md#retained-block-inputs.", "0.4.0", None;
    "esplora/*", SurfaceKind::Rest, Status::Extension, "", CORE_VERSION, "Esplora-compatible indexer HTTP surface at /api on the JSON-RPC listener (crates/wire/src/esplora.rs, docs/contracts/wallet-facing.md).", "0.4.0", None;

    "hashblock", SurfaceKind::Zmq, Status::ImplementedUnverified, "zmq", CORE_VERSION, "Requires the zmq cargo feature and a [[notifications.zmq]] TOML endpoint with the hashblock topic. See docs/book/src/use/zmq.md.", "0.4.0", None;
    "hashtx", SurfaceKind::Zmq, Status::ImplementedUnverified, "zmq", CORE_VERSION, "Requires the zmq cargo feature and a [[notifications.zmq]] TOML endpoint with the hashtx topic. See docs/book/src/use/zmq.md.", "0.4.0", None;
    "rawblock", SurfaceKind::Zmq, Status::ImplementedUnverified, "zmq", CORE_VERSION, "Requires the zmq cargo feature and a [[notifications.zmq]] TOML endpoint with the rawblock topic. See docs/book/src/use/zmq.md.", "0.4.0", None;
    "rawtx", SurfaceKind::Zmq, Status::ImplementedUnverified, "zmq", CORE_VERSION, "Requires the zmq cargo feature and a [[notifications.zmq]] TOML endpoint with the rawtx topic. See docs/book/src/use/zmq.md.", "0.4.0", None;
    "sequence", SurfaceKind::Zmq, Status::ImplementedUnverified, "zmq", CORE_VERSION, "Requires the zmq cargo feature and a [[notifications.zmq]] TOML endpoint with the sequence topic. See docs/book/src/use/zmq.md. Publishes C/D block events and A/R mempool events; A/R carry reversed txid, the label byte, and the mempool sequence as u64 LE (crates/wire/src/zmq.rs).", "0.4.0", None;
}

#[cfg(test)]
mod tests {
    use super::*;
    use sonic_rs::json;

    #[test]
    fn scan_start_and_gbt_long_poll_are_blocking() {
        for params in [
            json!(["start", []]),
            json!({"action":"start","scanobjects":[]}),
            json!({"args":["start",[]]}),
        ] {
            assert!(blocking_request(
                &json!({"method":"scantxoutset","params":params})
            ));
        }
        for params in [
            json!(["status"]),
            json!(["abort"]),
            json!({"action":"status"}),
        ] {
            assert!(!blocking_request(
                &json!({"method":"scantxoutset","params":params})
            ));
        }
        for params in [
            json!([{"longpollid": "x"}]),
            json!([{"longpollid": "bogus"}]),
        ] {
            assert!(blocking_request(
                &json!({"method":"getblocktemplate","params":params})
            ));
        }
        for params in [
            json!([]),
            json!([{"rules": ["segwit"]}]),
            json!([{"longpollid": null}]),
            json!([{"longpollid": 1}]),
            json!([{"mode": "proposal", "data": "00", "longpollid": "x"}]),
            json!([{"mode": "bogus", "longpollid": "x"}]),
            json!([{"mode": "template", "longpollid": 1}]),
        ] {
            assert!(
                !blocking_request(&json!({"method":"getblocktemplate","params":params})),
                "{params:?} must not hold a blocking worker"
            );
        }
    }

    #[test]
    fn tip_waits_are_blocking_requests() {
        for (method, params) in [
            ("waitfornewblock", json!([])),
            ("waitforblock", json!(["00".repeat(32)])),
            ("waitforblockheight", json!([1])),
        ] {
            assert!(
                blocking_request(&json!({"method": method, "params": params})),
                "{method} must be classified as a blocking request"
            );
        }
    }

    #[test]
    fn transaction_inspection_keeps_the_latch_without_blocking_admission() {
        for method in ["decoderawtransaction", "gettxoutproof"] {
            assert!(
                !blocking_request(&json!({"method": method, "params": []})),
                "{method} must take no blocking slot and close no keep-alive"
            );
            let row = REGISTRY
                .iter()
                .find(|row| row.entry.name == method)
                .unwrap_or_else(|| panic!("{method} is registered"));
            assert!(
                matches!(row.handler, Some(Dispatch::Cancellable(_))),
                "{method} must keep latch dispatch"
            );
        }
        for method in [
            "verifychain",
            "dumptxoutset",
            "gettxoutsetinfo",
            "compressrawtransaction",
            "decompressrawtransaction",
        ] {
            assert!(
                blocking_request(&json!({"method": method, "params": []})),
                "{method} must stay blocking-classified"
            );
        }
    }
}
