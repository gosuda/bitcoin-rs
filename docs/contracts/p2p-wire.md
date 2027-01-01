# P2P wire contract

Ownership and proof follow the [contracts precedence rule](README.md). `crates/p2p/src/compat.rs` owns the decoded command inventory and pinned Core version. [p2p-compatibility](../policies/p2p-compatibility.md) owns handshake fields, the reject-or-ignore matrix, and the deviation ledger (§7). It also owns the verification process (§5 table is a checked projection of `COMMANDS`).

## Wire surface (checked projection of `COMMANDS`)

Envelope (`wire.rs`): v1 frame is 4-byte magic, 12-byte NUL-padded command, u32 LE length, 4-byte checksum (double-SHA256 prefix), then payload. `MAX_MESSAGE_PAYLOAD` is 4,000,000 bytes on either transport. A v1 header declaring more is refused pre-body. Magic and ports come from `Network` (mainnet 8333, testnet3 18333, testnet4 48333, signet 38333, regtest 18444). Advertised protocol version is `70017` (`PROTOCOL_VERSION`; Core 31.1 uses `70016`). By default, the node enables BIP324 v2 with v1 detection and fallback (`--v2transport=false` pins v1). The library disables v2 by default for direct callers.

Handshake order: outbound sends `version`, `wtxidrelay` (BIP339), `sendaddrv2` (BIP155), `sendheaders` (BIP130). Inbound answers the same four. Then `verack` completes readiness. BIP434 `feature` announcements go between `version` and `verack`. They go only to peers at 70017 or higher. The post-handshake queue refuses `feature` and `set324alias` as a local caller error (lease cancelled, credit released, never shared backpressure). Stale-tip relay is default-off (`RelayOffers::stale_tip_relay`). When on, one `BIP332` announcement carries the one-byte `prefers_blocks` value. Package relay is default-off. `sendpackages` carries one LE u64 with `PKG_RELAY_PKGTXNS | PKG_RELAY_ANC` bits.

`version` fields:
- `version` is 70017 (deviation; `getheaders` version stays rust-bitcoin 70001).
- `services` is `NETWORK|WITNESS`, or `NETWORK_LIMITED|WITNESS` when pruned.
- `services` includes `P2P_V2` while v2transport is on.
- `services` includes `COMPACT_FILTERS` only when the filter index is ready.
- `relay` is true only for a full-relay connection when local `--blocksonly` is off.
- `user_agent` is `/bitcoin-rs:<version>/`, or `/bitcoin-rs:<version>(<c1>; <c2>)/` when `-uacomment` values are configured (Core's `FormatSubVersion` composition; comments validated against Core's BIP-0014 safe subset at startup and the composed string capped at Core's 256-byte `MAX_SUBVERSION_LENGTH`).
- `timestamp` is 0 (deviation, unscored by Core 31).
- `start_height` is the verified applied height, capped at `i32::MAX`. Without a verified committed tip, it is `0` (P2P-01).

The transaction relay and serving rules below apply to full-relay connections with local transaction relay enabled. P2P-01 specifies the `--blocksonly` exceptions.

| Command | Status | Bound and rule |
| :--- | :--- | :--- |
| `version`, `verack` | negotiated | Handshake order above; `verack`-before-`version` disconnects; a `version` below `MIN_PEER_PROTO_VERSION` (31800, Core's value) or above `i32::MAX` (negative in Core's signed field) disconnects the peer without discouragement; duplicate `version` is a handshake-ordering violation (no replacement, no replay; protected connections ignore it under the deadline); a non-handshake message before readiness disconnects the peer. The node ignores a valid `sendtxrcncl` offer between `version` and `verack`. Post-`verack` unknown commands are ignored, connection stays up. |
| `wtxidrelay`, `sendaddrv2`, `sendheaders` | negotiated | BIP339, BIP155, BIP130; sent in handshake, tracked inbound. |
| `feature` | negotiated | BIP434 draft, BIP324 short ID 37, no Core equivalent. Minimal `CompactSize` framing; id 4 to 80 bytes, data at most 512 bytes, else invalid decoded payload; the first valid `BIP332` (one-byte 0/1) and, on opted-in v2 connections, `BIP333` (any valid data) are retained per peer; unknown ids and invalid data for known ids are ignored; this node advertises printable ASCII (`0x20..=0x7e`) only. |
| `set324alias` | negotiated, opt-in | BIP333 draft. See P2P-11. Each of at most 255 entries has one ID in 1 to 255 and a 12-byte command field. The count uses minimal `CompactSize`. |
| `sendpackages`, `ancpkginfo`, `getpkgtxns`, `pkgtxns` | negotiated, opt-in | BIP331 draft, no Core equivalent (`packages.rs`). `sendpackages` is one LE u64; list messages carry a minimal `CompactSize` count of 1 to 100, then wtxids (`ancpkginfo`, `getpkgtxns`) or witness txs (`pkgtxns`); `ancpkginfo` rejects a repeated wtxid. Relay is the intersection of known bits both sides sent, active only post-handshake with peer `wtxidrelay` pre-`verack` and `fRelay` in its `version`; first peer `sendpackages` wins, `0`/unknown bits ignored, post-`verack` `sendpackages` changes nothing. `ancpkginfo` needs the `ANC` bit and `getpkgtxns`/`pkgtxns` need `PKGTXNS`, else `Misbehavior`; `getdata` for `MSG_PKGTXNS` is `Misbehavior` (notfound-only, never served); `inv` of a package-only type is `Misbehavior`. Received `pkgtxns` stays raw (at most `MAX_MESSAGE_PAYLOAD`), parsed only by the charging consumer. |
| `staletip` | negotiated, opt-in | BIP332 draft, no Core equivalent (`staletip.rs`); no fixed BIP324 short ID; BIP333 can assign one on v2. Over-header-limit payload ignored without punishment; other malformed payloads are invalid decoded payloads. Relayed only when the node enabled it, the peer negotiated `BIP332`, and IBD is inactive. |
| `ping`, `pong` | originated, served, consumed | Ready peers get `pong` with the received `ping` nonce. Each message-loop connection owes its first probe on the first pass after the handshake. VERSION-only feelers exit before that loop. Each admitted probe has a nonzero nonce. Only one probe can be outstanding. A matching `pong` settles it and supplies a nonnegative elapsed time to the connection's minimum-ping eviction protection (P2P-08). An unsolicited or nonzero mismatched `pong` changes no probe. A zero mismatched nonce settles the probe without a sample. Refused probes stay owed under the queue rules below. Later probes require `PING_INTERVAL` (2 min) since the previous probe and send-or-receive silence. Core also probes busy links. Core's separate unanswered-ping timeout is not enforced here. Liveness retains `TIMEOUT_INTERVAL` (20 min) silence expiry. Receive silence starts at the last decoded inbound message. Send silence starts at the last actual socket write. A queued probe is not send activity. |
| `inv` | consumed | Bound 50,000 vectors (`MAX_INV_PER_MSG`, Core `MAX_INV_SZ`). Missing tx vectors enter the connection-bound owner; only the selected eligible source gets `getdata`; `wtxidrelay` peers get `MSG_WTX` with actual wtxid, others `MSG_TX`; `NODE_WITNESS` sources get `MSG_WITNESS_TX` requests, others `MSG_TX`. IBD never requests tx vectors. Block vectors are never answered with body `getdata` (P2P-07). Outbound block announce falls back to single-block `inv` (`MSG_BLOCK`) past `MAX_BLOCKS_TO_ANNOUNCE` (8) behind the tip. |
| `getdata` | served | Bound 50,000. `MSG_BLOCK` streams stripped stored blocks, `MSG_WITNESS_BLOCK` witness-preserved (BIP144); tx from the mempool within the admission-sequence cutoff of the last successfully queued transaction `inv` on that connection, then from the most recent early-announced block on a mempool miss (including no cutoff); a held orphan is no serving source; misses from both sources answer `notfound`; block-relay-only peers get tx vectors removed; `MSG_TX` stripped, `MSG_WITNESS_TX`/`MSG_WTX` witness form. `MSG_CMPCT_BLOCK` within 5 of the applied tip gets `cmpctblock`, deeper gets the full witness `block`. Misses trail as one `notfound`; items served in request order. Saturation pauses serving and does not disconnect for saturation alone: no free item slot (4,096 queued) or no room for one worst-case block under the 64 MiB cap; parked `notfound` reserved at exact length; a 20-minute request or hold, or a dead writer, ends the session (aggregate-refused time excluded). |
| `notfound` | tx fallback | Matching tx request releases only its actual source and reconsiders retained alternatives; block entries ignored; same 50,000 bound. |
| `getheaders` | served | Answered from the active chain: first on-chain locator hash anchors, total miss anchors after genesis, stop hash truncates inclusively, at most 2,000 headers (Core per-message maximum); locator at most 101 hashes (`MAX_LOCATOR_SZ`); empty locator with zero stop answers nothing. |
| `getblocks` | ignored | Legacy locator request (deviation; Core answers `inv`); same locator bound. |
| `headers` | sink, outbound | Forwarded to header sync; new active tips announced via BIP130 `headers` (at most 8, `MAX_BLOCKS_TO_ANNOUNCE`) to `sendheaders` peers anchorable on active history; at most 2,000 per message. |
| `block` | sink | Forwarded with original wire bytes preserved; node-wide shared channel bounded once plus per-connection unsolicited share; window-requested bodies always admitted (P2P-07). |
| `tx` | sink | Forwarded from Ready peers into the bounded ingress channel, except in IBD where unsolicited bodies drop pre-ingress with no score and no disconnect; missing parents fetched txid-typed on the live connection; a full ingress channel drops the body while ping, headers, blocks keep flowing. |
| `mempool` | ignored | BIP35 deviation, silent. |
| `getaddr` | served | At most 32 retained IPv4/IPv6/Tor-v3/I2P addresses, once per full-relay connection; `sendaddrv2` peers get `addrv2` rows, others legacy `addr`; book-disabled connections stay silent. |
| `addr`, `addrv2` | consumed | 1,000-entry wire bound; 32-per-connection allowance (1 per 10 s); source-group and routability checks pre-retention; Tor v3 and I2P kept as `addrv2`; Tor v2, CJDNS, unknown families ignored; anonymous Tor circuits supply no learning source. |
| `feefilter` | applied | BIP133; valid nonnegative thresholds through `MAX_MONEY` filter queued outbound inv; invalid values ignored; never changes admission; 70013+ full-relay peers get rounded local floors on randomized refresh. |
| `sendcmpct` | negotiated | BIP152; low-bandwidth mode post-`verack`; at most 3 compact-v2 peers that supplied committed blocks on their current connections. Selection favors recent deliveries. An inbound peer cannot displace the last selected outbound peer; ready peers that requested high bandwidth get `cmpctblock` for new tips with known parent, including in `blocksonly` mode; early announce allowed for a PoW-valid tip child after the shared [block admission checks](validation-default.md#block-admission-invariants), with no retraction on later connect failure. |
| `cmpctblock`, `blocktxn` | sink | Reconstruction only for valid-PoW, non-invalid, known-parent, context-passing headers that beat applied work within 2 above the applied tip or answer an owned body fetch; other announcements route header-only to admission. Bounded per-peer reconstruction over prefilled plus short-ID matches against mempool and a 100-wtxid extra pool (replaced, orphan-held, sub-100,000-byte policy rejects; never coinbase; hint-only); v1 matches txid, v2 wtxid; missing fetched via same-connection `getblocktxn`; duplicate short ID, count mismatch, or bounds failure falls back to full `getdata`; deadline expiry drops silently. Completion re-verifies the txid merkle root (CVE-2012-2459) and rejects coinbaseless 64-byte-tx bodies (CVE-2017-12842), else falls back; verified blocks enter the ordinary pipeline. |
| `getblocktxn` | served | BIP152; stored non-invalid blocks within 10 of the applied tip answered (including newly stale); deeper uses full-block policy with stale validation and age; unknown blocks unanswered; past-end index on the `blocktxn` path disconnects; empty or non-increasing indexes rejected at the boundary; headroom gate runs pre-load and saturated leaves the request unanswered without disconnect. |
| `merkleblock`, `filterload`, `filteradd`, `filterclear` | ignored | BIP37; `NODE_BLOOM` never advertised. |
| `getcfilters`, `getcfheaders`, `getcfcheckpt` | served when enabled and ready | BIP157 basic type 0 only; active-chain stop; at most 1,000 filters or 2,000 hashes; checkpoints at positive 1,000 multiples; headroom-gated streaming; budget-stopped pass parks only the remainder (no replay, stop height pinned); other early stops or moved stops close the connection; unknown, unavailable, oversized unanswered. |
| `cfilter`, `cfheaders`, `cfcheckpt` | ignored | The node serves filters, never syncs through them. |
| `reject`, `alert` | decoded only, ignored | `reject` never sent (Core 31 emits none for tx results); `alert` decoded opaque, dead in Core. |
| `sendtxrcncl` and any other command | unknown | Between `version` and `verack`, ignore only `sendtxrcncl` with a nonzero little-endian u32 version and a u64 salt (12 bytes). Reject malformed offers. Never negotiate BIP330. Ignore unknown commands after readiness. |

Message policy for an ordinary automatic nonlocal peer:
- Unknown commands post-readiness are ignored.
- Invalid handshake ordering, invalid decoded payloads, and checksum failures disconnect with temporary avoidance.
- Wrong magic closes the transport without discouragement.
- Invalid command bytes or lengths above 4,000,000 close the transport (plus avoidance for ordinary remote IPs).
- `inv`/`getdata` above 50,000, `addr`/`addrv2` above 1,000, `headers` above 2,000, locators above 101, or `notfound` above 50,000 disconnect with avoidance.
- Past-end `getblocktxn` indexes disconnect with avoidance.
- Empty or non-increasing index lists also disconnect with avoidance (empty is stricter than Core).
- `tx` or tx `inv` on a block-relay-only connection disconnects without discouragement.
- `addr` on such a connection is ignored.

Queue accounting:
- Per-connection limit is 4,096 messages and 16 MiB (one quarter of the aggregate), plus a separate bounded control lane (8 messages, 64 KiB) for node-originated control frames.
- The keepalive `ping` charges the control lane, so a queued probe never consumes a data slot or byte a pending response needs.
- Control frames still charge the shared aggregate, keeping refusal retryable rather than exempt.
- A full lane or a dead writer refuses the probe as connection-local congestion (a deferral, never a keepalive stall).
- The writer channel stays strict FIFO with no control priority, so a probe admitted while data is queued joins behind it.
- Queue admission (probes included) is never send activity: the send-silence clock advances only when the writer's stream accounting accepts bytes, so a stalled writer cannot be masked by repeatedly admitted frames.
- Node aggregate is one strict 64 MiB cap shared by every connection of a `P2pService`.
- The pending total MUST NEVER rise above the cap at any instant, with no empty-queue exemption.
- A lone oversized message is admitted to an empty local queue but is still charged to the aggregate.
- Bulk body reservations MUST also fit under the cap minus one maximum frame.
- Deferred replies (`ping`, `getheaders`, answerable `getaddr`, `cmpctblock`/`blocktxn` follow-ups): the connection reads nothing until reservable, dispatches once, and never emits unreserved replies.
- Probe `ping` and outbound `getaddr` stay owed.
- Aggregate-refused time is a stall, not keepalive silence, parked-request age, or compact-filter allowance.
- Off-chain `getdata` and deep `getblocktxn` fallback need the recorded application count with timestamp.
- Their proof-equivalent age MUST be strictly below 30 days.
- Bodies parse and hash-check outside tree locks.
- Eligibility is rechecked post-read.
- Unknown, invalid, pruned, missing, or malformed bodies are never forwarded.

## Clauses

### `P2P-01`: Protocol wire framing and handshake compatibility

- **Owner**: `crates/p2p/src/compat.rs`: 43-command inventory (36 Core commands plus `feature`, four BIP331 package messages, `staletip`, and `set324alias`) and `PINNED_CORE_VERSION` (Core 31.1).
- **Scope**: `crates/p2p` wire/handshake/FSM/policy, `crates/node/src/p2p/chain_query.rs`, and node network flags.
- `ConnectionShared::advertised_height` samples `ChainQuery::committed_tip` for each inbound and outbound handshake, including a reconnect. `ActiveChainQuery` checks the applied tip's node hash and its height on the active header chain. A header-only advance cannot raise the advertised height. An absent query or an off-chain applied tip yields zero.
- `--blocksonly` defaults to off. When on, both handshake directions decline transaction relay and omit `sendpackages`, even if the peer offers it. The peer's `relay` bit cannot override local policy. The node does not request, admit, announce or serve loose transactions over P2P.
- On full-relay connections in this mode, the listener ignores valid `tx`, `feefilter` and transaction `inv` entries. It removes transaction and `MSG_ANCPKGINFO` vectors from `getdata` before lookup, without `notfound` for removed entries. Mixed messages retain their block entries. Address exchange and block traffic continue. Invalid package traffic keeps its protocol checks. Dedicated block-relay-only connections keep the disconnect rule above.
- Local checks: `chain_query.rs` covers headers ahead of the applied tip and a tip off the active branch. `listener.rs::both_ends_publish_the_negotiated_v2_session` compares the two advertised heights. The inbound and outbound handshake tests in `handshake.rs` check the relay bit and package offer together.
- Package ingress charges the lower bound of the heap that a decoded package owns.
- It sets no hard allocator ceiling.
- Compact block responses draw a fresh BIP152 serving nonce for each block.
- v1 handshake and inventory frames are byte-identical to rust-bitcoin `RawNetworkMessage`.
- `getdata` validates the stored body.
- `getdata` first looks up a loose transaction in the mempool under the connection's serving cutoff. A mempool miss then looks in the most recent early-announced block, as Core 31.1 `FindTxForGetData` does.
- A held orphan is no serving source. Its body is served only if the independent recent-block lookup contains that identity.
- The node relay owner records the mempool sequence sampled with eligible inventory only after that connection successfully queues a nonempty transaction `inv`.
- Incoming peer inventory, a refused send, and an empty relay tick never create or advance this serving cutoff. A replacement connection starts without one.
- An unset cutoff, including absent transaction relay policy or state, skips mempool body lookup. Sequence `0` is valid under `MPL-02` and is not the unset state. The recent-block lookup requires neither a cutoff nor a mempool inventory provider.
- For mempool lookup, the body must still reside under an admission no later than the cutoff. Removal and re-admission create a new admission even when the identity is unchanged. Sequence ages are compared modulo 2^64 against the current pool sequence under one read guard.
- Transaction-bearing initial and resumed `getdata` obtain the cutoff from the requesting connection. The mempool lookup checks eligibility before cloning, and releases the pool guard before sending or updating broadcast state.
- Negotiated ancestor-package and package-body responses apply the same cutoff to every member. They do not use the recent-block fallback. Local package-presence checks remain independent of serving authorization.
- `RecentBlockSlot` owns one immutable body and its typed txid/wtxid index. Each update builds at most two entries per transaction from `BlockImage` identity views, including coinbase, as Core `NewPoWValidBlock` does. The block hash comes from that same body.
- API change: `RecentBlockSlot` is a shared wiring handle. Construct it with `new(Arc<BlockMemory>)`, then pass clones to `BlockAnnouncer::with_recent_block` and `ActiveChainQuery::with_recent_block`. The former default constructor and direct load/store operations are removed. Publication belongs to the announcer; reads use `ChainQuery`. An independent `Arc<BlockImage>` read must not outlive its cache allocation receipt.
- Replacement publishes the body and index together. The slot mutex only exchanges or clones their shared owner. A short initial height check skips lower or equal heights before reservation or reclamation. Preparation and old-slot disposal occur outside both the slot mutex and the announcement-state mutex. The high-water check and publication stay under the announcement-state mutex, so a concurrent lower-height result cannot replace a higher one. A request searches the sorted index and materializes only the selected transaction after releasing the mutex. It does not scan the block or query stored history.
- Production installs the slot with the node's existing `BlockMemory` owner. Checked arithmetic computes its reservation before allocation: the cloned layout and identity heap, two typed index entries per transaction, and the held-owner allocation. Peer-origin shared raw bytes keep their original backing receipt and receive no second charge. The new receipt stays with the immutable owner until its last cache reader drops, including after replacement. This reservation covers new cache allocations. Local mining and compact reconstruction bind their producer-side raw receipts under `BUD-06`, so cache byte clones retain those charges.
- No default production slot creates a separate budget. Without a supplied slot, the query has no recent cache. A failed reservation leaves the existing slot and announcement high-water mark unchanged, skips this optional early announcement, and does not refuse chain validation. `recent_block_budget_refusal_preserves_slot_and_last_reader` checks this boundary, skipped-height reclamation, lock scope, concurrent replacement, and final release under the node ledger (BUD-01, BUD-03, BUD-06, BUD-07, SYNC-03).
- The existing early-relay hook fills this slot only for a SegWit-active tip child after the shared block admission checks, finality, and BIP34 checks. The announcer also requires inactive IBD and a new height above its early-relay high-water mark.
- This slot is no proof of successful script validation or durable commit. A later connect failure does not retract the early-announced body. The fallback publishes no applied-chain state and changes no mempool admission.
- The headroom gate precedes either lookup. `MSG_TX` strips witness; `MSG_WITNESS_TX` and `MSG_WTX` preserve it. When a mempool inventory provider exists, successful queue admission commits its broadcast marks under the original wtxid. A refused send restores them. Chain-only serving creates no broadcast mark.
- Proof: `recent_block_lookup_keeps_typed_identities_and_one_body`, `recent_block_getdata_preserves_privacy_and_broadcast_state`, `chain_only_getdata_serves_recent_transactions_without_inventory`, and `early_announce_sends_one_cmpctblock_to_parent_known_hb_peer` cover identity, replacement, producer publication, privacy, provider independence, and queue outcomes. `crates/node/src/p2p/block_announce.rs::recent_block_budget_refusal_preserves_slot_and_last_reader` checks refused reservations, skipped-height reclamation, concurrent replacement, and receipt lifetime. `crates/node/src/lifecycle.rs::startup_shares_recent_block_serving_and_ingress_memory` starts the node, serves recent transactions over a socket, and checks that cache and partial-frame receive charges use the same node memory owner. Existing `pow_valid_hook_tests` own the hook's admission boundary.
- `MSG_WITNESS_BLOCK` answers exact stored consensus bytes (`Message::BlockBytes`).
- `MSG_BLOCK` copies checked header, tx count, and stripped spans (BIP144).
- Neither format materializes scripts or witnesses.
- Malformed bodies are never forwarded.
- Stale stored blocks stay servable under policy validation and age bounds.
- Unsolicited announcements stay active-only.
- Response depth uses the applied frontier.
- Locator `getheaders` walks the applied chain (`ActiveChainQuery::headers_after`).
- Empty-locator single-header lookup stays header-best.
- Inbound `block` decodes once via `BlockImage::from_raw` (`Message::Block(BlockImage)`).
- Serving `Message::BlockBytes(Bytes)` stays raw-only.
- Before typed decoding on either transport, the connection loop reserves the parser bound.
- The primitive layout conservative parser and materialization bound is reserved through the node's shared `BlockMemory` owner. Its configured receive/image partition and foreground reserve are defined by BUD-05.
- This budget is shared by the connections of the service.
- Reservation waits check cancellation and hold no chain or scheduler lock.
- On receive pressure, v1 and v2 retain the partial frame and stop reading its socket. The message loop and both handshake readers wait for budget release and retry. Five seconds of refusal with no new frame bytes ends the connection and frees its receive allocation; any received byte restarts that clock.
- On decoder pressure, the connection waits for up to 250 ms before it drops the completed frame and continues reading. A dropped `block` or `cmpctblock` frame releases its matching body request. A dropped `blocktxn` releases its matching request if the connection still has the reconstruction. The connection discards that reconstruction. If the peer was serving a cold-front hedge, block sync clears the hedge and keeps the primary request. The peer remains eligible for retry. A request larger than its budget receives an immediate local error.
- The `p2p.ingress_dropped_frames` counter distinguishes image transfer refusal from decoder wait expiry.
- Full-block decoding keeps the raw backing receipt with the bytes and shrinks the separate decoder reservation to attributed metadata. Compact completion splits its existing materialization receipt into full raw capacity and distinct metadata.
- Raw byte clones and slices retain their receipt after `InboundBlock` or staging is dropped. The separate metadata receipt travels with `InboundBlock` through the inbound queue and binding checks until staging or drop.
- Parser errors return the reservation by RAII.
- During handshake, the existing FSM readiness rule rejects `block` before typed decoding.
- Production transport receive buffers are charged through BUD-01 and BUD-05. Allocator or RSS overhead is outside this attributed-byte accounting.
- The transport frame and connection bounds still apply.
- Cancellation predicates run outside the ingress budget mutex, including on retries after a wait.
- A decoded charge exceeding its peak reservation returns a local I/O error.
- This error preserves the original credit until disposal instead of panicking or silently undercounting.
- This local allocation failure does not punish the peer.
- `BlockStager` separately enforces `SyncBudget::max_retained_bytes` over wire bytes plus attributed decoded heap. The node limits this ceiling to the image ingress allowance.
- An individually oversized body or a non-frontier body without room is dropped for retry.
- The expected frontier may evict unprotected bodies to fit, using the existing requeue path.
- The live and historical stagers each own their budget.
- Window failure restoration transfers owned decoded bodies back into staging without duplicating their heap.
- `check_body_binding`, consensus validation, and durable commit remain with their existing owners.
- A memory refusal never marks a header consensus-invalid.
- Proof: `crates/p2p/src/inbound/block_memory.rs` (`message_loop_retries_receive_pressure_and_releases_backing_on_cancellation`, `v1_handshake_waits_on_receive_pressure_instead_of_spinning`, `bip324_handshake_waits_on_receive_pressure_instead_of_spinning`, `raw_admission_pauses_before_reading_body_and_resumes_same_frame`) covers receive-pressure retry and cancellation release across v1 and BIP324; `crates/p2p/src/bip324/reader.rs` (`received_len_counts_encrypted_length_field_across_body_reads`) and `crates/p2p/src/listener.rs` (`receive_stall_clock_restarts_on_progress_and_fires_without_it`, `receive_stall_clock_preserves_deadline_across_empty_socket_polls`) cover byte-progress tracking and the 5-second receive-pressure stall clock; `crates/p2p/src/inbound/block_memory.rs` (`decode_admission_resumes_after_image_credit_is_released`, `decode_admission_yields_after_bounded_wait_on_retained_raw_memory`, `raw_image_transfer_refusal_drops_block_with_inventory_and_keeps_connection`, `ingress_dropped_frames_metric_distinguishes_raw_transfer_from_decode`) and `crates/p2p/src/transport.rs` (`a_v2_block_refused_for_image_budget_is_observed_then_dropped`) cover decoder wait expiry, raw image-transfer block drop release, and the labeled `p2p.ingress_dropped_frames` metric; `crates/node/src/p2p/block_stager.rs` (`estimate_sized_blocks_stop_at_the_retained_budget_without_eviction`, `decoded_heap_limits_staging_and_expected_frontier_can_evict_a_fat_tail`, `decoded_attribution_follows_insert_drain_and_restore_apart_from_serialized_bytes`) covers `BlockStager`'s retained-byte ceiling.
- Proof: `crates/p2p/src/inbound/block_memory.rs::compact_responses_dropped_at_decode_admission_report_their_block` checks the identities of dropped compact responses. `crates/p2p/src/compact_blocks.rs::discarded_blocktxn_releases_only_a_matching_live_reconstruction` checks matching, expiry, and credit release. `crates/node/src/p2p/sync.rs::cold_start_stall_hedges_front_without_reassigning_owner` checks that a local drop clears the hedge and keeps the original owner eligible.
- Handshake boundary: BIP434 send window is keyed on remote version plus local verack.
- BIP434 features never enter the post-handshake queue.
- Version reply sends offered sendpackages once pre-verack.
- BIP434 windows preserve BIP332 and BIP331 on v1 and v2.
- A `version` below `MIN_PEER_PROTO_VERSION` (31800) or above `i32::MAX` disconnects the peer before the FSM stores the version. It is not misbehavior, so the peer gets no discouragement score.
- Local and loopback proofs apply, not live Core evidence.
- Proof: `crates/consensus/src/primitives/version.rs` (`sub_version_composes_comments_in_cores_shape`, `ua_comment_safety_matches_cores_bip14_subset`) for the BIP-0014 formatter; `crates/node/src/config.rs` (`ua_comments_are_validated_and_resolved_in_cores_shape`) for startup validation and resolution into the advertised subversion; `crates/p2p/src/listener.rs` handshake regressions (`ordinary_handshake_still_requires_services_and_verack`, `rejected_ordinary_version_updates_services_without_good`) drive `run_outbound_handshake`, which writes the version frame from the configured `shared.user_agent` through `handshake::version_message`; `crates/p2p/src/fsm.rs` (`versions_below_the_minimum_peer_protocol_are_refused_without_state`) pins the lower and signed-`i32` boundaries, state preservation, and non-misbehavior result; `crates/p2p/src/handshake.rs` (`obsolete_remote_version_ends_the_inbound_handshake_without_misbehavior`) and `crates/p2p/src/wire.rs` (`inbound_wrapping_keeps_an_obsolete_version_out_of_misbehavior`) cover the inbound refusal path.

### `P2P-02`: Connection lifecycle and peer lease ownership

- `crates/p2p` owns sessions and `PeerLease`; `crates/node/src/p2p` owns orchestration over them.
- `PeerRemote` distinguishes a destination from an anonymous inbound Tor circuit (keeps `ConnectionId`).
- A static `=onion` bind occupies the only P2P listener in the selected bind list. It requires a numeric loopback socket with a nonzero port. The node and service both call `P2pServiceConfig::validate_onion_listener` before binding. It rejects Tor control, an `onlynet` list that excludes onion, and a proxy or SAM endpoint with the same canonical IP and port. See [P2P compatibility policy](../policies/p2p-compatibility.md#overlay-transports).
- Each stream on that socket gets an anonymous Tor connection identity. The loopback hop supplies neither an address-book source nor local or `noban` privileges. The tag does not enable outbound onion dialing.
- Local checks: the `onion_listener_*` cases in `bin/bitcoin-rs/src/config.rs` and `crates/node/src/config.rs` check list precedence, tag syntax, endpoint conflicts and route restrictions.
- Address book and dial take only `PeerEndpoint`.
- Netgroup classification MUST NOT rewrite a dial endpoint.
- Transaction attribution keeps the connection id without a destination.
- Automatic discouragement: P2P `BannedReader` plus bounded ephemeral policy.
- Listener records only typed remote violations from a current lease.
- Immutable exclusion snapshots precede addrman locks.
- Socket admission rechecks exclusion.
- Manual, local, and operator protection and Core deviations live in policy §6.
- Live lane: `BITCOIN_RS_NODE` vs `BITCOIN_RS_REFERENCE_BITCOIND` (pinned Core 31.1).
- Run `cargo test -p bitcoin-rs-e2e --test suite peer_discouragement::` on loopback.
- Protected oversized-headers senders stay connected.
- Unprotected local senders disconnect and reconnect.
- RPC shows `noban`, and no manual ban is added.
- Nonlocal avoidance, retention capacity, and expiry are untested.
- Node sync coordinator consumes lifecycle events without duplicating replacement or cancellation.
- Parent requests validate the delivering connection and enqueue under peer-table authority.
- Cancelled-lease requests enqueue nothing.
- Every queued outbound message is prepaid from the connection budget (16 MiB share) and the node aggregate.
- The aggregate is `SharedOutboundBudget` (64 MiB per `P2pService`, strict: pending total never above cap).
- Only one owner exists at a time (reservation, then `QueuedFrame`, then writer burst).
- The reservation is released exactly once on every exit (written, refused, channel-dropped, writer-exit drain).
- Bulk body reservations MUST also fit under cap minus one maximum frame.
- Refusals: connection-bounds (`Local`) refusal cancels the lease.
- Aggregate (`Shared`) refusal is backpressure only.
- The sender defers, parks, returns, or retries next tick under shared refusal.
- A control-lane probe is the one `Local` refusal that does not cancel: lane-full or dead-writer congestion defers with the probe still owed (Keepalive below).
- The aggregate never ends a session.
- Shared-refusal stalls are not keepalive silence, parked-request age, or compact-filter allowance.
- Keepalive: a message-loop connection's first pass after the handshake owes an immediate `ping` (Core 31.1 `MaybeSendPing` with epoch-initialized `m_ping_start`, both establishments); later probes follow `PING_INTERVAL` (2 min) of send-or-receive silence with a fresh nonce. Probes use the bounded control lane, not data slots. A full data lane cannot consume the probe slot, but the aggregate cap still applies. FIFO order can delay an admitted probe behind queued data. A refused probe stays owed until sent, draining ahead of deferred replies once room returns (already-queued data keeps its FIFO order). Send silence is derived from actual writer progress, not queue admission: the writer's stream accounting stamps the lease's shared send-activity clock at the exact point the socket accepts bytes (any accepted write counts, data frames included), the message loop observes that clock each pass, and an admitted-but-unwritten probe never advances it — so with a stalled writer and live inbound traffic the connection still expires `TIMEOUT_INTERVAL` (20 min) after its last actual write, while a healthy writer's writes (probes included) keep resetting it. Refusal classification keeps the clock honest: aggregate (`Shared`) refusals are a stall, lane-full or dead-writer refusals are connection-local congestion that is not, so expiry stays the `TIMEOUT_INTERVAL` (20 min) silence rules of the ping row above and a wire-silent peer whose queue is stuck full still expires. Proof: `crates/p2p/src/listener.rs` (`first_probe_is_owed_immediately`, `probes_owe_one_ping_per_idle_interval`, `a_refused_probe_stays_owed_until_sent`, `refusal_classification_keeps_the_silence_clock_honest`, `an_admitted_probe_is_not_send_activity`), `crates/p2p/src/connection.rs` (`control_lane_charges_no_data_slot_and_keeps_data_capacity`, `a_full_control_lane_refuses_local_and_returns_with_room`, `control_lane_refusal_follows_aggregate_backpressure`), `crates/p2p/src/counters.rs` (`send_activity_advances_only_on_actual_socket_writes` for the stamp-what-the-socket-took wiring the writer-thread clone shares), `crates/p2p/src/listener.rs` (`message_loop_probes_a_fresh_peer_immediately_then_stays_quiet`), `crates/p2p/src/listener.rs` (`blocked_writer_send_silence_expires_despite_inbound_traffic` — a writer that accepts nothing, live inbound pings, an admitted probe: expiry still `TIMEOUT_INTERVAL` after the last actual write; `healthy_writer_actual_writes_reset_the_send_silence_clock`; `tiny_item_flood_pauses_at_the_item_cap_and_drains_in_order` for full data capacity and order under saturation with the probe not lost), and `crates/p2p/src/listener.rs` (`request_deferred_not_reply`) for the refused probe staying owed and draining first.
- Scheduler keys on connection identity.
- Each tick runs two sweeps over the live set.
- A live ready event runs one sweep.
- A stale event runs none.
- Every sweep releases window assignments, elections, probe racers, header requests, and deferred body fetches owned outside the live set.
- A same-address replacement inherits nothing.
- A start during shutdown or a worker join MUST return the already-started error. After shutdown, the service MUST release any remaining automatic address claims when it joins the bootstrap worker. A later session cannot inherit those claims.

### `P2P-03`: Demonstrated best-known-height credit and request eligibility

- **Owner**: `peer_table.rs` credit record (`PeerInfo.best_known_height` plus retained accepted header tips) and identity-checked mutation (`note_announced_tip`, `note_announced_height`).
- **Owner**: `sync.rs` eligibility and ordering (`sync_peer_candidate`, `outranks`) plus active-branch filter.
- Credit starts at handshake `start_height`.
- Credit rises monotonically (never lowered).
- Credit rises only by the delivering connection (no same-address inheritance).
- Credit rises only for accepted headers whose retained tip shares ancestry with the reselected best chain.
- A winning fork earns credit in the same tick.
- A retained tip attests its deepest active-chain ancestor (`shared_active_height`).
- On-active tips attest their own height.
- Losing-fork tips attest the shared prefix.
- Newly-winning retained tips are re-evaluated before selection.
- Body or hedge selection MAY ask up to the greater of handshake credit and deepest shared ancestor across retained tips.
- Branch evidence raises, never lowers below carried credit.
- An unasked peer is judged by timed-out requests, never skipped silently (issue #1153).
- Compaction runs per credit refresh.
- Tips resolving on-chain at or below the recorded maximum are dropped.
- Only unresolved fork tips plus the max-resolving tip are kept.
- Unresolved tips dedupe to the maximal tip per branch and cap at `MAX_UNRESOLVED_DEMONSTRATED_TIPS`.

### `P2P-04`: Connected-socket posture and vectored emission

- **Owner**: `CountingStream::from_connected` (`counters.rs`).
- Every accepted or dialed `TcpStream` is wrapped pre-handshake.
- The constructor disables Nagle (`TCP_NODELAY`).
- `CountingStream` forwards `write_vectored`.
- This forwarding allows `wire::write_message` to emit header plus payload in one syscall.
- A `write`-only wrapper would re-split the frame.
- Handshake, reader, and writer-thread clone share one `PeerCounters`.
- The same accepted-byte point feeds the lease's send-activity clock (the keepalive send-silence feed, P2P-02), and the writer-thread clone carries both.
- Per-message receive buckets: every command this node processes inbound — Core v31.1's known-command list plus this node's supported extensions (`feature`, BIP331 `sendpackages`/`ancpkginfo`/`getpkgtxns`/`pkgtxns`, BIP332 `staletip`, BIP333 `set324alias`) — counts under its own name; decoded-only (`alert`, `reject`) and unknown commands fold into `*other*`. A deliberate divergence from Core's internal whitelist: our supported extensions carry their own receive buckets, while the observable RPC contract (`bytesrecv_per_msg` shape, Core-known names, fixed map size) stays as pinned. Proof: `crates/p2p/src/counters.rs` (`receive_buckets_cover_core_v31_known_commands`, `feature_counts_by_name_in_both_directions`, `received_extension_commands_count_under_their_own_names`, `unknown_and_send_only_receives_fold_into_other`).
- Timeouts stay with the listener (handshake vs message-loop poll intervals differ).
- A poll timeout never loses inbound bytes.
- `Peer::read_message` reads via `wire::V1Receiver`.
- `wire::V1Receiver` retains partial header and payload across `TimedOut` and `WouldBlock`.
- A stalled frame pins only received bytes, never the declared length.

### `P2P-05`: Canonical frontier recovery without invented peer credit

- A decoded wire `headers` response received before its request deadline marks that exact connection's request `ResponseQueued` before channel backpressure.
- Receipt stops peer-silence expiry without consuming the request, advancing presync, or granting header credit.
- The admission drain still owns those transitions.
- Queued responses retain request ownership and defer chain-sync eviction until processed.
- Body-carried headers, late responses, and retired or replaced sources cannot acknowledge a request.
- Request publication excludes receipt callbacks under the peer-table lock, followed by the scheduler lock.
- Neither lock is held during channel waits.
- Receipt and timeout retirement settle under the same scheduler lock.
- The applied chain plus selected header ancestry own the next required body.
- The download cursor is a scan hint.
- An unowned frontier behind the hint becomes requestable again, including applied rollback with unchanged headers.
- Pending and staged bodies keep ownership.
- With at least two eligible peers, the default scheduler divides the pending window into stripes. The count and byte limits still apply to the entire window.
- Only a staged descendant of the pending frontier can start its stall timer. A block on a competing branch does not qualify.
- Before the scheduler measures the interval between frontier deliveries, staging must also reach half the count limit or half the retained byte limit.
- After that measurement, one staged descendant is sufficient. A busy apply path suppresses blame. The scheduler must observe a full adaptive interval of owner silence before eviction.
- The body owner timeout scales with active downloaders up to the greater of 20 minutes and one target block interval.
- Past handshake credit (P2P-03), only a subsequent accepted active-branch announcement grants body capability.
- Losing the last credited peer MUST NOT require restart or an unsolicited announcement from a survivor.
- Header request plus timeout pace discovery.
- Empty answers mark a request answered and keep its original timestamp.
- Identical retries pace to five seconds from that timestamp.
- Answered requests are not blamed as silence.
- Frontier requests use the same five-second deadline while unanswered.
- An unanswered chain-sync eviction probe holds its gate for the existing two-minute `HEADERS_RESPONSE_TIME`.
- A nonempty batch consumes its request only when usable (admitted, or already known in full).
- A rejecting batch keeps the gate and moves the deadline to the answer.
- Expiry strikes only the exact unanswered connection.
- Ordinary frontier expiry clears the gate, marks the connection unresponsive, and disconnects it while another usable peer remains.
- The next tick then elects another peer.
- Strikes rank the connection below equal advertisers.
- The live-set sweep drops strikes with dead work, so a replacement starts clean.
- Only silence is blamed (Core `net_processing.cpp` clears on a connecting header).
- The below-floor and live download-twice timeout (P2P-10) retires its source even as the last usable peer.
- A body whose embedded header cannot attach releases its owner's gate before the ancestry request (`clear_header_request_for`).
- A wire `headers` answer keeps its gate, and the live request suppresses locator replay.
- A full-page connected batch continues from its own last header (Core `MAX_HEADERS_RESULTS`).
- The locator doubles its step only past ten entries.
- Indexed walk and parent-walk produce the same schedule (Core `GetLocator`, `chain.cpp`).
- Session validation and request publication hold the peer table before download and header-request state.
- A cancelled ready event never waits on the writer nor mutates replacement state.
- Binding failures reject the delivery, not the branch.
- Rejection logs carry source, byte/tx counts, and coinbase-witness shape.
- Compact-reconstruction logs share the block hash.
- A header ahead of the applied chain is not `getblockhash` evidence.

### `P2P-06`: Body-carried announcements reach header admission

- **Owner**: `ConnectionShared::send_block` forwards every inbound body's embedded header to the headers sink.
- `BlockSync::admit_staged_headers` retries staged bodies still lacking a tree node.
- No body becomes the apply-frontier expectation while the tree lacks its hash.
- Every path (`block` answers and pushes, reconstructed compact blocks, `cmpctblock` announcements) routes its embedded header into the same admission drain as `headers`.
- Therefore credit (P2P-03), peer-fault disconnect, and ancestry requests apply uniformly.
- An unattachable (`MissingParent`) or inadmissible (`Refused`) batch requests ancestry from the delivering peer (or an eligible full-witness peer if sourceless).
- The batch is never silently dropped.
- `Refused` re-requests pace to the request timeout (`refused_rerequest_at`).
- Forwarded headers are marked non-responses (`InboundHeaders::wire_response = false`).
- They consume no pending slot (otherwise every body would redeem a silent peer).
- Their one release is the recovery path.
- An unattachable body-carried header frees its owner's gate so the motivated ancestry request reaches the wire with the delivery (P2P-05).
- The stager holds one `BlockImage` per entry.
- Staged retries carry the delivering connection (`ReceivedBlock::source`).
- An admitting retry credits that peer (`note_announced_tip`).
- A peer-fault rejection discards the staged body (never re-queued; window record released at drain).
- Disconnection of the source marks it unresponsive, the same outcome as a rejected `headers` batch.
- Recorded sources persist for work-floor validation and post-disconnect retry.
- Exact-source checks block credit or fault on a same-address replacement.
- The inbound drain drops retired-source deliveries at dequeue, pre-routing, without holding peer-table authority through validation and staging.
- Credit and fault still require the exact source to be current.
- Compact self-fetches (`RequestMissing` `getblocktxn`, `Fallback` `getdata`) are marked (`mark_owned_fetch`).
- On tip admission the window records the hash pending under the delivering connection (`mark_owned_fetch`) so scheduling issues no duplicate `getdata`.
- Marks honor window capacity, per-peer inflight share, and request frontier.
- Unattached tips wait in bounded `SchedulerState::owned_body_fetches` and resolve at ancestry admission.
- Stale-source marks drop.
- Delivery resolves like window requests.
- Expiry or disconnect returns the fetch to scheduling.
- Every removal path releases owned `getheaders` gates.
- These paths include wire consumption, send failure, and peer-fault disconnects in both drains via identity-exact `clear_header_request_for`.
- Other paths include the live-set sweep in P2P-02 (see connection lifecycle).
- Therefore a reconnect inherits no dead deadline.

### `P2P-07`: Block announcements lead with headers; ingress is bounded twice

- **Outbound announcements**: `BlockAnnouncer` (`crates/node/src/p2p/block_announce.rs`) reconsiders the current committed tip when a connection becomes ready, even if the tip did not change. No proactive announcement runs during IBD.
- For an unchanged tip, a successful enqueue suppresses repeat announcements only for that connection ID. A disconnect removes that ID. A replacement starts without the previous connection's enqueue record, anchor or high-bandwidth selection. A refused enqueue leaves the latest committed tip eligible for retry.
- Sending a single-block `inv` does not establish a header anchor. Without a usable anchor, even a `sendheaders` peer gets `inv`. With an anchor, a header announcement must reach the tip in at most eight headers. `--blocksonly` prevents the node from requesting high bandwidth or fetching a compact block. It does not prevent a peer from requesting compact blocks from the node.
- Local checks distinguish a replacement connection from a surviving connection. Only the replacement receives the unchanged tip again. After a failed send, the retry announces the latest committed tip.

- **Owner**: block branch of `dispatch_inbound_full` (`dispatch.rs`), `BlockSync::announce_block` (`sync.rs`), and `BlockSync::drain_block_announcements` (`sync/headers.rs`).
- `MSG_BLOCK`/`MSG_WITNESS_BLOCK` invs indicate availability, never body requests.
- Each inv queues against the announcing connection for the header drain.
- The header drain credits known hashes (`note_announced_tip`, P2P-03).
- The header drain asks headers for unknown ones.
- Bodies come only from header admission plus the download window (Core 31.1 `net_processing.cpp`).
- Transaction vectors keep relay gate, have-filter, and witness upgrade.
- The queue holds one entry per connection. A new entry keeps the first hash for peer credit. After the drain credits a known hash, the next unprocessed hash can earn credit even if a header request is pending.
- If no request is pending and the entry contains only copies of one known hash, the drain sends no request. A different hash before the drain sets a pending header request. Repeats cannot cancel it.
- While another request owns the frontier, the drain still credits a known first hash. The pending request waits for the owner to release the frontier.
- If the shared outbound budget prevents a `getheaders` request, the drain keeps the announcement for retry only while its source connection is current. The drain discards stale announcements. A replacement connection does not inherit them.
- The owner never changes mid-flight.
- Local checks cover repeated and distinct hashes from one connection and credit for a later known hash while another connection owns the request. When two peers announce unknown blocks, one receives `getheaders`. The other waits until the first request clears. These checks do not establish a bound on wait time or fairness under sustained arrivals. The [evidence index](evidence-index.md) lists the tests for `P2P-07`.
- Near-tip direct fetch: `direct_fetch_announced_tip` asks the proving connection for the body inside the admitting drain (Core `HeadersDirectFetchBlocks` and `CanDirectFetch`).
- The call proceeds via `send_getdata_for_pending_blocks`.
- Window budget, per-peer inflight cap, pending ownership, and compact flavor for a single near-tip BIP152 fetch apply unchanged.
- Off-branch tips stay with the ordinary scheduler.
- Tips leaving the frontier more than `COMPACT_RELAY_NEAR_TIP_BLOCKS` below also stay with the ordinary scheduler.
- Ingress bounds: node-wide shared inbound block channel (`P2pServiceConfig::inbound_block_queue_limit` from `INBOUND_BLOCK_CHANNEL_LIMIT`).
- Per-connection unsolicited share ahead of it (`PeerLease::admit_block_forward`, `MAX_UNSOLICITED_BLOCK_FORWARDS`, `connection.rs`).
- Window-owned bodies (requests, deferred compact fetches via `owns_body_fetch`) are always admitted.
- Over-bound unsolicited bodies drop with their carried header (refused bodies MUST NOT grow the header queue).
- A drop records a debug record and increments `node.sync.dropped_unsolicited_blocks`.
- The listener never blocks on the channel.
- The connection is never disconnected for this bound alone.
- Credit rides the payload and releases at sync take.
- Ownership and credit are per-connection (no inheritance).
- **Header ingress and tick fairness**: `P2pService` owns a shared channel capped at 64 header batches (`INBOUND_HEADER_QUEUE_LIMIT` in `crates/p2p/src/service.rs`).
- Wire decoding bounds a batch to 2,000 headers.
- Body and compact announcements carry one header.
- Stale-tip pages carry at most 20.
- Full ingress waits with 100 ms cancellation checks in `ConnectionShared::send_headers`.
- It retains the whole batch and its `wire_response` identity until admission, session/lease cancellation, or receiver disconnection.
- No peer-table, scheduler, or transition lock is held while waiting.
- The body remains queued before its carried header.
- `BlockSync::drain_inbound_headers` consumes at most 32 batches per tick, including empty and stale-source entries.
- It stops once it has consumed 4,000 headers.
- It finishes the current batch, so a final wire page can overshoot by at most 1,999 headers.
- Pages are never split.
- Request consumption, live presync cursors, and owned body fetches retain their existing admission path.
- Block drain, recovery, and scheduling then run.
- The remainder is driven by the existing inbound wake or periodic sync tick, without a new scheduler.
- The queue's maximum decoded header payload is `64 * 2,000 * size_of::<Header>()`.
- Channel and Vec metadata, in-flight producers, bodies, allocator overhead, and process RSS are separate.
- `node.sync.inbound_header_queue_depth` samples the remaining batch count at existing sync-metrics emission points.
- It does not sample the peak or byte count.
- Queue residence is local processing time, not peer silence (P2P-05).
- Permanent consensus failure (`WindowCommitDisposition::Permanent`, apply pass or branch-switch `ConnectFailed` via staged source): `punish_permanent_delivery_source` disconnects the deliverer.
- For apply pass, disconnection occurs after invalid-hash purge.
- For branch-switch, disconnection occurs before the purge drops the source entry.
- Disconnection releases its `getheaders` gate.
- It marks the peer unresponsive only when that exact connection was current and removed.
- It increments `node.sync.invalid_block_disconnects`.
- `BodyMutated` and `Operational` stay retryable and non-punitive.
- `Fatal` halts admission without peer blame.
- An unrecoverable storage-engine failure settles `Fatal`: a failed undo write, a failed block-body write, a failed coin or durable-head commit, and a failed recovery checkpoint publication.
- `Fatal` closes the chainstate for recovery through `fail_closed_for_recovery`: the commit loop schedules no retry, the event loop requests node shutdown, and the supervisor restart replays the durable state with a clean engine.
- `getblockchaininfo` reports the closed chainstate as `is_apply_halted` until the process exits.
- A transient storage read or write refusal that the engine resolves stays `Operational`, and the caller retries under its owning mechanism.
- `BodyMutated` names only delivered bytes (header stays valid, body re-fetched).
- These include Merkle or witness mismatch.
- They also include a coinbaseless body holding a 64-byte witness-stripped tx (`SixtyFourByteMutation`; CVE-2017-12842, Core `IsBlockMutated`).
- Other coinbaseless bodies are `Permanent`.
- Pre-staging binding failures keep delivery-rejection policy.
- Unresolved-body quota: hash-unresolvable staged bodies owe admission later (`gate_pending`), capped at `MAX_UNRESOLVED_STAGED_BODIES` (`sync/receive.rs`).

Proof for header ingress:
- A peer's pong waits for the last header batch from that connection. Cancelling the lease releases the waiter without sending a pong. The listener test checks both outcomes.
- `crates/node/src/p2p.rs` covers sustained wire and body forwarding into real sync ticks.
- It covers bounded queue occupancy, body application, full-queue ordering, cancellation, and disconnection.
- `crates/node/src/p2p/sync.rs` covers message and header work limits.
- It also covers block application and request scheduling while headers remain queued.
- During presync, a queued continuation waits across a tick without counting as peer silence. The check then completes the redownload without a backlog.
- These are local behavioral proofs, not a live-network throughput or multi-peer fairness campaign.

### `P2P-08`: Inbound admission and the outbound service gate

- **Owner**: `PeerTable::try_register_inbound` (capacity/eviction), `select_inbound_to_evict` (`eviction.rs`, choice), `serve` accept loop (`listener.rs`, sole inbound caller).
- **Owner**: `has_all_desirable_service_flags` (sole ordinary outbound predicate).
- The accept loop reserves the inbound lease before spawning the handshake thread.
- Reservation, live inbound count, and eviction are one table operation.
- Cap: `max_inbound = max_peer_connections - outbound_full_relay_slots - outbound_block_relay_slots`.
- Arrivals first evict the `SelectNodeToEvict` port (Core remainder `net.h`, eviction `net.cpp`).
- Outbound and `NoBan` connections are never chosen.
- Every read on a cancelled lease fails, so an evicted connection stops mid-payload.
- Core closes evicted sockets at once.
- All-protected candidates, or an address holding a live outbound connection the newcomer would replace, mean close with no lease or thread.
- Same-address live-inbound replacement is admitted without eviction into its predecessor's slot.
- The live count derives from the live set (no drift).
- Failed spawns release the reservation.
- Protection order follows Core:
  - Four by process-keyed netgroup hash.
  - Eight by lowest minimum ping time. Proof: `eviction::tests::eight_lowest_minimum_pings_protect_connections` and `zero_ping_is_measured_and_unknown_ping_is_not_fast` in `crates/p2p/src/eviction.rs` check Core's eight-connection rule and measured-zero priority.
  - Four most-recent mempool-accepted tx deliverers.
  - Up to eight wanted-service block-relay-only most-recent committed-block deliverers.
  - Four most-recent committed-block deliverers.
  - Half of the rest by uptime, with up to half of this protection reserved for I2P, local, and onion connections. The reserved quota is shared among nonempty classes, with smaller classes first. Equal class sizes use the fixed order I2P, local, onion, as in Core with the unsupported CJDNS class absent. Each pass shares the remaining quota equally, with a minimum allocation of one per class, and stops when the quota is filled. A class with fewer connections releases its unused share to the remaining classes. Each class protects its longest-connected candidates. Any unused reserved quota returns to general uptime protection. Proof: `eviction::tests::network_ratio_matches_core_v31_1_vectors` in `crates/p2p/src/eviction.rs` checks Core's retained-candidate vectors and reversed input order. `absent_network_groups_leave_half_protected_by_uptime` checks empty classes and small sets.
- Anonymous Tor circuits count as onion connections, never as the proxy's local IP address. Proof: `network_ratio_matches_core_v31_1_vectors` repeats the Core vectors with anonymous Tor identities.
- CJDNS is unsupported. Ordinary IPv6 ULA addresses do not receive CJDNS protection.
- `Keepalive` owns one outstanding nonce. It captures the start instant before queue handoff and retains it only after successful admission. Proof: `listener::keepalive_tests::only_the_outstanding_nonce_records_ping_time` in `crates/p2p/src/listener.rs` checks matching and stale replies and one outstanding probe.
- `PeerTable` owns the minimum successful elapsed time for each exact live connection. Proof: `peer_table::tests::ping_samples_keep_the_connection_minimum_for_eviction` in `crates/p2p/src/peer_table.rs` checks the retained minimum. `listener::tests::matching_wire_pong_protects_the_live_inbound_connection` in `crates/p2p/src/listener.rs` checks the socket-to-eviction path.
- A matching reply with zero elapsed time is a valid sample. Negative elapsed time settles the probe without changing the minimum. Proof: `listener::keepalive_tests::zero_and_negative_ping_times_follow_core_settlement` checks both boundaries.
- An unknown minimum ping has lower protection priority than every measured minimum.
- A slower later sample cannot increase the minimum.
- A replacement connection starts with no sample. A callback from a replaced or cancelled connection cannot update it. Proof: `peer_table::tests::replacement_connections_never_inherit_ping_protection` checks both boundaries.
- Then evict the newest connection of the largest-remaining netgroup.
- `set_network_active` and conditional socket registration share the table write lock.
- Disable-first admits nothing (no lease, replacement, or capacity mutation).
- Register-first cancels the admitted lease for its owner to remove.
- Re-enabling admits fresh leases only.
- I/O, metadata, and logging stay outside the lock.
- In-flight TCP may finish post-disable.
- Rejected registration closes pre-metadata/handshake.
- Ordinary outbound handshake ends connections whose `version` lacks the desirable set.
- Desirable set is `NETWORK | WITNESS`, or `NETWORK_LIMITED | WITNESS` while the local tip is younger than 144 blocks.
- The check precedes usable publication, so unservable dials never hold replaceable selection slots.
- Inbound handshakes and VERSION-only feelers are not service-gated (Core).
- Selection, anchors, dispatch, and the pre-TCP check reuse the predicate against current AddrMan metadata.
- Accepted ordinary VERSION updates metadata pre-rejection without Good.
- Unknown DNS metadata keeps its bootstrap exemption.
- Any observed VERSION (including zero services) is known metadata.
- Representation and persistence live in policy §7 (see deviations).
- Manual dials and feelers bypass the prefilter.
- Advertised set follows prune (`init.cpp`): `WITNESS | NETWORK` normally, `WITNESS | NETWORK_LIMITED` when `storage.prune_target_mb > 0`.
- Both handshake paths use `P2pServiceConfig::local_services`.

These local behavioral proofs do not establish complete Core peer-lifecycle parity. Policy §7 items 11 and 12 own the remaining differences.

### `P2P-09`: Block-body service eligibility

- **Owner**: `download_window/policy.rs` defines service eligibility for automatic block-body requests.
- Automatic requests use `serves_requested_height`. For fan-out and prefix probes, `statically_fanout_eligible` also excludes inbound peers.
- The `BlockDownloadPolicy` contains the node IBD latch, the requested height, and an optional effective peer height. When the peer has demonstrated no tip, the scheduler can use the claimed height. Otherwise, it checks the demonstrated tips against the active chain.
- The cold-front hedge uses `classify_body_source` with the peer's effective height, the active front height, and the node IBD latch.
- None of these paths re-derives a witness rule.
- During initial block download only `NODE_NETWORK` qualifies (`net_processing.cpp`).
- Afterward a peer without it qualifies only inside the last 288 blocks of its demonstrated chain (`NODE_NETWORK_LIMITED_MIN_BLOCKS`).
- A peer below the requested height never qualifies.
- Inbound peers stay outside the set (attacker-chosen; counting them is the recorded under-fill regression).
- Service clause and window soft-block clause stay separate on `FanoutCandidate`.
- Fan-out, probe set, and counted threshold require both clauses.
- A soft-blocked peer still serves as single-deep-peer last resort.
- Header requests stay open to every peer above the applied height regardless of services.
- For an operator-selected peer, `getblockfrompeer` uses the [API-02 rules](external-api.md#api-02-json-rpc-mechanics-and-the-wallet-free-surface). It requires a ready witness peer. It does not apply the automatic peer-selection rules.

### `P2P-10`: Header presync gates admission on committed work

- **Owner**: `HeadersSyncState` (`sync/headers_presync.rs`) is the sole admission decider for a page that continues a live presync state. `BlockSync::presync_fork` (`sync/headers.rs`) is the sole admission decider for all other pages.
- `BlockSync::route_headers_batch` (`sync/headers.rs`) is the only P2P caller of chain header admission.
- The P2P caller sends an empty page, a self-valid page at or above the threshold, a page with an `Invalid` first parent, or headers from presync. It sends no collected page before presync verifies it.
- Authority: Core `HeadersSync` (`headerssync.h`, `headerssync.cpp`, wired at `net_processing.cpp`).
- Page self-validity: `BlockSync::presync_fork` owns this precondition for every page from a peer that does not continue a live presync state, on the `headers` route and on the body-carried and stale-tip route.
- A page that continues a live presync state does not go through `presync_fork`. `HeadersSyncState::process` checks each header. It submits only the headers that its redownload pass verified to chainstate. A continuity break in this page is not a peer fault. Core checks the full message with `CheckHeadersPoW` before the continuation check.
- Each header of the page MUST pass its own proof of work and MUST link to the header before it. The first header MUST link to its known parent.
- If one header fails, the node refuses the full page with that error. It sends none of that page to chain header admission or presync. `is_peer_fault` classifies the error and a peer fault disconnects the source.
- This is the Core order: `CheckHeadersPoW` in `ProcessHeadersMessage` checks the full message before it processes a header.
- If the parent of the first header is unknown, the node refuses the full page before chainstate admission. It returns the proof-of-work error if that check fails, else `MissingParent`. `MissingParent` starts an ancestry request. It is not a peer fault. The node asks the source for a `headers` page or a body-carried page. For a staged body retry, it asks an eligible peer with `request_headers_from_eligible`. This also applies to a page that starts with a known header without a parent, such as genesis.
- If the parent of the first header is `Invalid`, the page goes to chainstate admission. Admission stores no header of it and gives `KnownInvalidHeader` for a known first header, a proof-of-work error for a first header that fails it, or else `InvalidParent`.
- A `KnownInvalidHeader` refusal disconnects an automatic outbound source. It does not disconnect an inbound or manual source. This is the Core discouragement boundary for a peer that follows an invalid chain.
- Proof: `cached_invalid_headers_disconnect_only_unprotected_outbound_sources` in `crates/node/src/p2p/sync.rs` proves the direct header-batch boundary, `discard_inadmissible_header_bodies_retains_protected_cached_invalid_sources` in `crates/node/src/p2p/sync.rs` proves the staged-body retry boundary, and `source_inbound_or_manual_identifies_protected_sources` in `crates/p2p/src/peer_table.rs` proves the direction/manual classification.
- The node does not store a self-valid page below the threshold on the body-carried and stale-tip route. If its first header fails a contextual rule, the node returns that error before chainstate admission.
- A nonempty page without a source whose first parent is known and valid is subject to the same work gate and contextual admission checks as a body-carried page. A staged body retains its recorded source after the peer disconnects. The node does not park a presync cursor for a staged header because the retry is not a wire response.
- Proof: `retired_source_staged_header_stays_below_the_work_floor` in `crates/node/src/p2p/sync.rs` stages a child of genesis with no source and verifies that the node does not store its header below the work floor.
- A self-valid page at or above the threshold whose later header fails a contextual rule keeps its valid prefix. The threshold check uses the proof of work of the full page.
- Proof: in `crates/node/src/p2p/sync.rs`, `a_failed_pow_keeps_a_low_work_embedded_page_out_of_the_tree`, `a_non_continuous_last_header_keeps_a_longer_embedded_page_out` and `a_non_continuous_wire_page_is_refused_before_presync` prove full-page validation. `a_genesis_first_wire_page_stores_no_fork` and `a_genesis_first_embedded_page_stores_no_fork` prove the parent rule. `a_contextually_invalid_low_work_embedded_page_is_refused_without_admission` proves contextual refusal. `an_unconnected_page_with_a_failed_first_pow_blames_its_peer` proves the disconnect.
- Chains below the anti-DoS work threshold are collected first. The threshold is `max(minimum_chain_work, applied-tip work - 144 blocks of the tip's work)` (Core `GetAntiDoSWorkThreshold`; `BlockSync::anti_dos_work_threshold`), so a low-work fork off an old block is never stored. The decision and the presync state use one computed value. If the applied tip is missing from the block tree, the threshold is the larger of `minimum_chain_work` and the full tip work.
- Side-branch cap: `BlockTree::off_best_node_count` gives the number of retained tree nodes that are not on the ancestry of the best header tip. `BlockTree` removes no node, every root is at height 0, and every child is one height above its parent. Therefore this count is the node count minus the best tip height minus one.
- The cap is `MAX_OFF_BEST_HEADERS`. It is defined in the same module as `BlockSync::anti_dos_work_threshold`. Its value is `MAX_HEADERS_MESSAGE_COUNT` (2,000), the largest `headers` page. Below the cap, one full page of side headers can enter under the threshold above. Therefore, while the count is below the cap, the cap does not affect an honest competing branch page that has less work than the best header tip.
- The node calculates the threshold again for each page, from the count at that time. Below the cap, the threshold is the near-tip threshold of the bullet above. At or above the cap, the threshold is the larger of the near-tip threshold and the best header tip work plus one. `presync_fork` calculates this one value for the direct-admission decision and for a new presync state, on the `headers` route and on the body-carried and stale-tip route.
- The first time in a process that the node calculates the threshold with the count at or above the cap, it writes one warning log entry. The entry gives the count and the raised threshold.
- At or above the cap, the threshold is different from Core `GetAntiDoSWorkThreshold`: a page must have more work than the best header tip, not only more work than the applied tip minus 144 blocks. Below the cap, the threshold is the same as Core.
- At or above the cap, a page with less work or equal work goes to presync on the `headers` route and is not stored on the body-carried and stale-tip route. A page that extends the best header tip has more work than the tip. It goes directly to the block tree only if its claimed work also reaches the near-tip threshold (for example `minimum_chain_work`). If not, it goes to presync on the `headers` route and is not stored on the body-carried and stale-tip route. A batch whose headers are all known adds no node (`BlockSync::known_batch_outcome`).
- The count can decrease. A branch that becomes the best header tip can add fewer nodes than its height gain when its headers have less work each (minimum-difficulty headers, a retarget boundary). A rollback of an AssumeUTXO chainstate replaces the tree. A restart restores valid side nodes from the checkpoint header artifact but not `Invalid` nodes.
- The cap is not a hard limit. Stored nodes and the off-best count grow in different ways:
  - Stored nodes: a page that goes directly to the block tree stores at most its own headers. At or above the cap, its claimed chainwork (the chainwork of its fork point plus the proof of work of the page) is more than the chainwork of the best header tip. Thus the proof of work of the page is more than the best tip chainwork minus the fork point chainwork. The page that reaches the cap is checked against the lower threshold and can store up to 2,000 headers, so it can take the count up to 1,999 above the cap.
  - Off-best count: a page that becomes the best header tip moves the displaced part of the old best ancestry off the best ancestry. This part can have more nodes than the page when the work for each header is not the same (for example, one header of higher difficulty can displace a long tail of minimum-difficulty headers). No node is stored for this change.
  - If a later header of a page fails a contextual rule, the valid prefix stays. The prefix has at least one header fewer than the page.
- Proof: `off_best_node_count_matches_an_ancestry_walk_on_every_tree_shape` in `crates/chain/src/chain/tree.rs` proves the count. The `side_cap_*` tests in `crates/node/src/p2p/sync.rs` prove the raised threshold on both routes, the minimum-chain-work floor, presync for heavier forks, and the threshold after a restart.
- These inputs do not go through this gate:
  - A page that continues a live presync state. The state keeps the threshold from the time it starts, so a state that starts below the cap can admit its chain after the count reaches the cap. This is the Core rule: `HeadersSyncState` sets its minimum required work when it starts, and its commitments and redownload use that value. The state admits a chain only after the chain shows that work, so each such admission costs real near-tip proof of work.
  - Local operator header submission (`submitheader`, through `MiningControl::submit_header`). The node trusts this input.
- Checks include per-header continuity, own proof of work, and permitted difficulty transition.
- The chain reduces to one salted commitment bit per `commitment_period` heights.
- Header presync stores one-bit verification commitments in packed sixty-four-bit words.
- This layout prevents memory allocation denial of service.
- Nothing is inserted and no bodies are requested during this pass.
- Floor crossing restarts the sync at the fork point.
- The node re-verifies every header against commitments and admits in wire order.
- The download-twice rule stops one unsynced connection installing an endless minimum-difficulty chain cheaper than the honest chain.
- State keys on `PeerSource` (no inheritance).
- Spent or faulted states are removed for a fresh sync with fresh salt.
- Lost-continuity breaks inside a live presync state are possibly benign (connection kept, `headerssync.cpp`). A continuity break inside the page that starts a state is a page self-validity fault.
- Every other failure disconnects (bad PoW, impermitted transition, commitment divergence, commitment or buffer bounds).
- One lifecycle entry owns the optional presync cursor plus wire request.
- A nonempty answer clears only the request.
- An empty answer ends presync but retains the answered request with its original timestamp.
- Exact-source teardown removes the entry.
- Unanswered requests suppress competing `getheaders` on that connection.
- Suppression lasts five seconds for ordinary frontier (including PRESYNC and REDOWNLOAD continuations).
- Suppression lasts the existing two-minute window for chain-sync eviction probes.
- Answered requests pace only identical locator or target pairs until five seconds from the original timestamp.
- Only an unanswered below-floor or PRESYNC/REDOWNLOAD timeout retires connection plus state pre-processing, even as the last usable peer.
- Recovery starts elsewhere.
- Retired or replaced-source deliveries are ignored at the ingress identity check.
- Foreground bodies accepted while current may finish staging and retry embedded headers post-retirement.
- The source is kept for work-floor validation.
- Exact-source credit or fault excludes the replacement.
- The wire has no request id for overlapping responses.
- Mirror serving rule: below assumed work the node answers `getheaders` empty (`ActiveChainQuery::headers_after`).

### `P2P-11`: BIP324 v2 transport negotiation

- **Owner**: `transport.rs` (negotiation, split halves); `bip324.rs` (key schedule, ciphers, handshake machine, packet reader, type encoding).
- A BIP324 packet contains an encrypted three-byte length field, a sealed one-byte header, sealed payload bytes, and a sixteen-byte authentication tag.
- Default: node `v2transport` is on (Core default), advertising `NODE_P2P_V2`.
- `P2pServiceConfig::v2_transport` defaults off for direct library users.
- With node v2 transport off, all connections use v1 and the node omits `NODE_P2P_V2`. Startup rejects `--v2only` with `--v2transport=false`.
- A v2-key opener failing the v1 magic check disconnects without discouragement (Core wrong-start close, `PeerError::inbound`).
- Inbound (v2 on): read the first 16 bytes.
- A v1 `version` under local magic goes to the v1 decoder unless `--v2only` is set. In that mode, the listener closes before replying.
- v1 `version` under foreign magic is refused.
- Anything else is a v2 key answered with key plus garbage.
- Nothing is sent before v1 is ruled out.
- Outbound by default: with v2 enabled, manual dials and automatic dials to `NODE_P2P_V2` addresses start v2. `--v2only` forces v2 on every dial, even without a service hint.
- `addnode` accepts an optional `v2transport` value. Omission or `null` uses node policy. `false` forces v1. `true` prefers v2, not v2-only. `P2pService::validate_dial_transport` rejects a disabled transport before queue or pin changes (RPC `-8`). `remove` validates but never dials.
- `OutboundDial::v2_transport` applies to one request. An `add` pin retains its choice across retries until removal. If the requested transport differs from the permanent pin, `onetry` can try the requested policy. It does not change the pin or its retry schedule. It cannot start a second connection to the same destination. A queued notification for a removed pin MUST NOT initiate a connection. Neither changes the node's service flags or another dial's policy.
- A failed v2 handshake can retry once over v1 only if the peer sent no bytes, the dial is still active and node policy permits v1. The retry counts as neither a failure nor misbehavior.
- Local checks in `service.rs`: `queued_manual_dials_retry_an_unanswered_v2_handshake_only_when_permitted`, `add_node_transport_conflicts_never_create_a_pin_or_queue_a_dial` and `add_node_transport_is_scoped_to_each_request_and_survives_a_full_queue`.
- The transport and version handshakes share one 60 s deadline.
- A peer is never ready before its transport handshake completes.
- At session start the connection thread keeps the receive half.
- The writer thread takes the send half.
- BIP333 is off by default. On v2 only, `RelayOffers::bip333_aliases` enables the BIP434 `BIP333` offer between `version` and `verack`. The local offer has empty data.
- After its `verack`, the peer can send `set324alias` only if this node sent the offer. The peer need not send its own offer to change its outbound IDs.
- The receiver validates the complete vector before it changes the connection's receive table. It applies entries in wire order before the next packet. The last assignment to an ID replaces any previous assignment, including a fixed ID. Unknown names share one unknown command. The long form remains valid.
- The packet reader resolves the command before block image admission, byte accounting, and payload decode. The same admission rules apply to both encodings.
- The local writer uses only the aliases that this node sent after the peer advertised `BIP333`. The writer takes this mapping with the send half. Neither mapping survives a disconnect.
- Lease budgets stay in v1 frame lengths either way.
- `CountingStream` counts actual bytes.
- Failures: transport errors (unterminated garbage, auth failure, oversized packet) end the connection without discouragement, because BIP324 authenticates no peer.
- Malformed messages inside authenticated packets keep v1 misbehavior rules.
- Empty or undefined-type messages drop without disconnect.
- Observability: negotiated transport publishes in `PeerInfo::transport`.
- `getpeerinfo` reports Core-style `transport_protocol_type` (`v1`/`v2`).
- It reports the v2 session id as hex in byte order (empty for v1).
- Both ends derive the same id.
- Bounds: garbage at most 4095 bytes.
- Terminator scan reads only to its earliest possible end.
- Contents above 1 + 12 + 4,000,000 bytes are refused pre-body.
- v2 payloads send at most 4,000,000 bytes.
- Stalled packets retain only received bytes.
- Proof: Known untyped commands from `CORE_UNTYPED_COMMANDS` keep distinct receive buckets, as the long form does. Truly unknown names map to generic `unknown` and do not reject the alias vector. `crates/p2p/src/transport.rs::bip333_known_untyped_and_unknown_aliases_resolve_for_accounting` sends an alias vector with `sendtxrcncl` and a truly unknown name through the encrypted reader. It checks distinct `sendtxrcncl` accounting against generic `unknown` accounting. `crates/p2p/src/transport.rs::bip333_block_overrides_resolve_before_image_lane_admission` checks that aliased commands resolve before image lane admission. The `test: bitcoin-rs-p2p` profile in `scripts/ci-pr.sh` runs both tests.

### `P2P-12`: Regtest addconnection dials

- **Owner**: `P2pService::add_connection` (`service.rs`, admission and queueing), `spawn_addconnection_dial` and `ConnectionOrigin::AddConnection` (`listener.rs`, dial and lease kind), `PeerLease::addconnection_kind` (`connection.rs`, session label), `addconnection` (`crates/wire/src/handlers/network.rs`, RPC validation).
- The RPC refuses with `-1` before resolution or dialing when the chain is not regtest, as Core maps the thrown runtime error to `RPC_MISC_ERROR`.
- `outbound-full-relay` and `addr-fetch` use the full-relay role. `block-relay-only` and `feeler` use the block-relay-only role.
- Admission MUST count each automatic dial exactly once from dispatch, both in flight and after registration. It MUST count each explicit reservation exactly once. The peer table serializes the count and reservation. An explicit dial keeps the reservation in the queue, during TCP setup and fallback, and through the session. A failure, cancellation, or completed session releases it.
- Manual sessions use no automatic slots. The full-relay and block-relay limits apply separately. Address fetches and feelers use only the total limit. An automatic probe counts toward the total for explicit admission, but it does not occupy a steady relay slot. A full slot or queue returns `-34`.
- Transport validation, banned-destination refusal, and disabled-network refusal run before queueing. An inactive network answers success without queueing, as `addnode onetry` does.
- An explicit dial MUST NOT create a manual pin or schedule a reconnect. A rejected explicit dial does not defer an address-book entry.
- Explicit dials bypass the address-book queued check and the ordinary-services prefilter. They keep the banned destination check at queue time and at dial time.
- `getpeerinfo` reports the requested kind for the session. `NetTrace` labels the kind.
- A feeler uses the existing feeler session. It closes when the remote version arrives. An addr-fetch session always owes one `getaddr`. It appears in `getpeerinfo` but MUST NOT enter the sync or transaction relay candidate set. The address-fetch loop processes addresses, keepalives and transport aliases only. It closes after an `addr` or `addrv2` message with more than one entry, or when the connection is more than five minutes old.
- An explicit `v2transport=true` dial starts v2 without an address-book service hint. The existing unanswered-v2 fallback retries once over v1. `false` forces v1 unless node policy requires v2. See `P2P-11`.
- Proof: `addconnection_queues_an_explicit_dial_without_a_pin`, `addconnection_capacity_counts_sessions_and_pending_not_manual_peers`, `transient_dials_use_total_capacity_without_taking_a_relay_slot`, and `explicit_dial_retries_an_unanswered_v2_handshake_over_v1` in `crates/p2p/src/service.rs`; `addr_fetch_ignores_headers_and_inventory_but_answers_ping`, `addr_fetch_disconnects_after_more_than_one_address`, `addr_fetch_expires_without_waiting_for_another_message` in `crates/p2p/src/listener.rs`; `addr_fetch_is_visible_but_does_not_supply_sync_work` in `crates/p2p/src/peer_table.rs`; `missing_parent_probe_skips_address_fetch_connections` in `crates/node/src/p2p/sync/headers.rs`; the `addconnection_*` tests in `crates/wire/src/handlers/network.rs`.

## P2P synchronization and inbound eviction scope limits

- `BlockSync` owns header-request planning and `getdata` fan-out.
- The chainstate owner admits headers and applies blocks. `BlockSync` uses the concrete sync endpoint.
- `P2pService` holds no shadow window.
- Inbound eviction retains the service, recency, block-credit, and discouragement differences in policy §7 item 12.

## Verification boundaries

Codec, handshake, dispatcher, scheduler, listener, and node/process tests own their respective wire and lifecycle boundaries. Live Core comparisons require the pinned/provisioned reference and configured evidence lane. The live gaps and unsupported external feature results above remain explicit.
