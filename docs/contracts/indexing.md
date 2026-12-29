# Indexing contract

**Contract version: 1.12** (2026-12-16)

The normative contract for node-owned indexing runtimes, capability gating, and asynchronous reconciliation across restarts, reorganizations, and selective rebuilds.

Changes to capability, persistence or scheduling requirements must update the owning clause and its executable proof together.

Owners:
- `DerivedIndexRuntime` and worker state in `crates/index/src/runtime.rs`:
  - reconciliation, cursor commits, bounded preparation, and rollback in `reconciliation.rs`, `cursor.rs`, `catch_up.rs`, and `rollback.rs`.
- `DerivedIndexQueryEngine` in `crates/index/src/runtime/query.rs`:
  - shared snapshot gate, public entrypoints, `query/transactions.rs` and `query/scripts.rs` ownership, and `QueryBudget` accounting.
- Worker supervision and backend opening in `runtime/lifecycle.rs` and `runtime/startup.rs`.
- Durable mutation `IndexWriter` (`crates/index/src/index/write.rs`).
- Snapshot reads `IndexReader` (`crates/index/src/index/snapshot.rs`).
- Capability and watermark representations (`crates/index/src/index/capability.rs`).
- Status mapping by `DerivedIndexLifecycle` onto wire types in `crates/index/src/capabilities.rs` (no parallel status enum).
- Portable bundles in `crates/index/src/portable.rs` and `portable/` modules run by the worker in `runtime/startup.rs`.
- Node owns only the one-shot request:
  - option parsing in `crates/node/src/options.rs`, validation in `crates/node/src/config.rs`, directive in `crates/node/src/state.rs`.

## Clauses

### `IDX-08`: Worker wake scheduling

- A wake MUST increment the runtime revision.
- Wake notifications are coalesced.
- At most one wake notification can wait in the queue.
- A quiet wait ends after one quiet period. A wake during the wait MUST NOT extend it.
- A shutdown request takes precedence over a quiet wait or an expired batch deadline.
- A shutdown request MUST return the stopped result without waiting for a wake.
- An expired batch deadline MUST return the deadline result without waiting for a wake.
- A queued wake MUST interrupt an unexpired batch wait and return the woken result without changing the batch deadline.
- These rules are behavioral requirements, not timing guarantees.
- Test durations are only scheduling mechanics.
- Proof: `crates/index/src/runtime.rs` (`quiet_wait_ends_after_one_period_while_wakes_continue`).

### `IDX-01`: Capability configuration and internal enablement

- CLI `--txindex` (env `BITCOIN_RS_TXINDEX`, configuration `txindex=1`) enables the `TxLookup` capability in the transaction index store.
- `TxLookup` builds Core-compatible transaction identifier lookup rows (`TxidRow`) and outpoint value positions.
- CLI `--scriptindex` or `--script-index` (env `BITCOIN_RS_SCRIPTINDEX`, configuration `scriptindex=1`) selects `full` and enables `ScriptHistory`.
- `ScriptHistory` builds script-keyed history occurrence rows plus outpoint-keyed spender rows (`SpendingPrefixRow`).
- Setting `scriptindex=utxo` enables only the compact `ScriptLive` view.
- Setting `scriptindex=full` enables both `ScriptLive` and `ScriptHistory`.
- Historical boolean spellings (`true`, `1`, `yes`) continue to mean `full`.
- Spellings (`false`, `0`, `no`) mean disabled.
- The node provides no history-only mode.
- Enabling either `--txindex` or `--scriptindex` spawns exactly one node-owned `DerivedIndexRuntime` worker thread.
- Enabling both options permits both capability row families to share a single block-body parse and atomic forward commit batch when their watermarks align.
- CLI `--blockfilterindex` (env `BITCOIN_RS_BLOCKFILTERINDEX`, configuration `blockfilterindex=1`) enables `CompactFilters` in that same worker and store.
- The `CompactFilters` capability defaults to false.
- It enables neither transaction lookup nor script indexes.
- With the `silent-payments` build feature, `--silent-payments` enables the BIP352 tweak index in the same worker and store. It defaults to false.
- The tweak index does not require or enable `TxLookup`, `ScriptHistory`, `ScriptLive`, or `CompactFilters`. These four ordinary capabilities form `IndexCapabilities::ALL`.
- With all indexes off, the node opens no derived worker and no index namespace.
- Filter generation runs only for this capability, asynchronously after validation.

### `IDX-02`: Capability advertisement and Core compatibility

- Only explicit `--txindex` advertises the Core `txindex` capability in RPC `getindexinfo`.
- Only explicit `--txindex` enables historical `getrawtransaction` verbose and raw lookups across confirmed blocks.
- `--scriptindex=utxo` provides only unspent-output queries.
- `--scriptindex` with its historical boolean spelling or `full` also provides generic script history and spender queries.
- These modes support Esplora and RPC routes without advertising Core `txindex` unless `--txindex` is set.
- `getindexinfo` reports `synced: true` if and only if the advertised capability watermark matches the active chain tip height and hash.
- Compact filters appear as `basic block filter index` in `getindexinfo`.
- While the filter store opens, its status is `synced: false` with no published height above zero. A worker failure or abandoned open remains an error. The node MUST NOT advertise filter service while opening.
- `NODE_COMPACT_FILTERS` is added to new P2P handshakes and `getnetworkinfo` only while this index is healthy and caught up.
- Existing connections cannot change their version message.
- Every filter request still checks query readiness.
- `getcapabilities` reports one compiled txindex row.
- A missing worker is `enabled: false` / `Disabled`.
- An attached worker supplies the row through `DerivedIndexCapabilitySource`.
- Proof: `crates/index/src/capabilities.rs` (`missing_source_is_the_disabled_txindex_row`, `attached_source_is_the_worker_row`).
- This row covers transaction and script capabilities only; filter-only operation leaves it disabled.
- Filter progress, reconciliation, and local failures do not change that row.
- `getindexinfo` and service flags report filter status.
- Proof:
  - `crates/index/src/runtime.rs` (`filter_failure_refuses_filters_but_preserves_durable_progress_and_tx_queries`)
  - `crates/wire/tests.rs` (`compact_filter_rpc_exposes_only_enabled_ready_data`)
- `crates/p2p/src/listener.rs` (`unbacked_filter_service_bit_is_removed_from_handshake`)
- `ScriptLive` is self-contained under format 11 (PRJ-11).
- Its 43-byte key is `script-hash-prefix || full-outpoint`.
- Its value stores `script_hash` followed by the compact varint coin payload `varint(compress_amount(value)) || varint((height << 1) | coinbase)` with Core's `CompressAmount` and minimal varints; decoding refuses truncated input, malformed varints, amount overflow, height overflow, and trailing bytes.
- Readers exact-check the full script hash directly from the stored coin without requiring a live UTXO read or chain-transition lock.
- Deletes are exact point deletes carrying the undo coin pre-image, so a prefix collision cannot remove another script's output.
- `ScriptHistory` persists one occurrence family in `ColumnFamily::Funding`.
- It is keyed by `(script_hash_prefix, inverted big-endian height)`.
- The value holds one 71-byte occurrence per transaction:
  - full `script_hash`
  - `txid`
  - 6-byte transaction position
  - a flag byte
- Stored `ScriptPost` items keep each funding and spending event, including events with the same transaction ordinal. The history reader merges these items into one public occurrence per script and transaction with both flags.
- The spent script comes from authoritative UTXO or undo state.
- A missing spent script fails preparation with `MissingSpentCoin` instead of writing a partial history.
- `ColumnFamily::SpendDir` keeps outpoint-keyed spend events for `spender` queries only. Each format 11 key is `generation_BE8 || funding_txid_prefix_8 || vout_BE4 || spending_height_BE4 || spending_ordinal_BE4`; its value is empty.
- `funding_txid_prefix_8` is the first eight bytes of the transaction id of the spent outpoint. Two outpoints can have the same prefix and the same output index. A spend row is thus a candidate. The reader MUST compare the full outpoint with the inputs of the spending transaction before it reports a spend. The spending ordinal in the key keeps one row for each spending transaction.
- Two inputs of one transaction can spend outpoints that have the same prefix and the same output index. Those inputs have the same key. The writer MUST write one row for that key.
- `ColumnFamily::TxDir` keeps two rows for each transaction. The txid row key is `generation_BE8 || 0x01 || txid_prefix_8 || ordinal_BE4`; its value is `height_BE4 || offset_LE4 || len_LE4`. The ordinal row key is `generation_BE8 || 0x02 || ordinal_BE4`; its value is `txid_32 || height_BE4 || offset_LE4 || len_LE4 || block_hash_32`.
- Two transaction ids can have the same `txid_prefix_8`. A txid row is thus a candidate. The reader MUST compare the full transaction id, from the ordinal row or from the transaction bytes at the position, before it reports a transaction.
- Each spend event MUST be stored independently of the funding transaction's creation height or retained coverage. The spender transaction directory resolves only the spending occurrence; funding discovery is not required.
- Each occurrence names the script and the block position.
- A history page is one bounded seek over one script prefix.
- Exact script-hash comparison filters prefix collisions without loading a block.
- `confirmed_history` returns every occurrence in height order.
- `confirmed_history_page` returns one newest-first page after an exclusive `(height, position)` cursor.
- It reads at most one height-row scan per 32 rows.
- `history_cursor` resolves an `API-09` transaction id to that cursor through `TxLookup` rows.
- The resolution picks the newest covered occurrence of that transaction id.
- A pre-BIP34 duplicate transaction id names several rows of one script history.
- The public cursor names the transaction id and carries no height.
- A page lists a record only when the transaction index resolves its transaction id to that height.
- A duplicated transaction id lists once, at its newest covered occurrence.
- A cursor page never repeats a listed record and never drops a listed row.
- Therefore a cursor page requires the transaction index.
- An enabled `TxLookup` whose watermark is not at the applied tip refuses a cursor page with `Retry`.
- An enabled `TxLookup` whose floor does not cover the page refuses a cursor page with a typed unavailable cause.
- Without `TxLookup`, the page starts from the first page, as `API-09` defines for an unknown cursor.
- Proof: `crates/index/tests.rs` (`same_tx_fund_and_spend_keeps_both_posting_occurrences`) checks stored funding and spending events merge into one public occurrence with both flags; `crates/index/src/index.rs` (`spend_event_codec_keeps_the_outpoint_prefix_and_rejects_noncanonical_lengths`) checks the format 11 spend-row layout; `crates/index/src/segment/read.rs` (`spends_with_one_outpoint_prefix_at_one_height_keep_a_row_for_each_spender`, `transactions_with_one_txid_prefix_at_one_height_keep_both_positions`) checks that rows with the same prefix stay separate candidates; `crates/index/src/segment/bulk_builder.rs` (`one_transaction_that_spends_two_outpoints_with_one_prefix_has_one_spend_row`) and `crates/index/src/segment.rs` (`one_transaction_that_spends_two_outpoints_with_one_prefix_seals_one_spend_row`) check that one transaction writes one row for one key; `crates/index/tests.rs` (`spending_rows_carry_transaction_positions`) checks stored transaction positions.

### `IDX-03`: Query gating and snapshot consistency

- Script history and live queries have a configurable `scripthash-limit` (default 25,000 candidate funding positions, matching outputs, or live locators).
- Query scan and read counts scale with this allowance.
- The shared row and byte budgets stay in force.
- Esplora maps the explicit script-limit refusal to HTTP 422.
- Statistics remain exact or fail.
- Limits never produce capped successful statistics.
- History pages retain the full funding and outpoint scan because an old output can have a recent spender.
- Spender candidates are grouped by height and position.
- Bodies strictly below a proven page boundary need not be resolved.
- Same-height ties, exclusive cursors, compact-prefix verification, and fallback reads retain their existing semantics.
- This is not an O(page-size) history index.
- Proof:
  - `crates/index/src/runtime/query/scripts.rs`:
    - `duplicated_txid_cursor_pages_cover_the_full_history`
    - `duplicated_txid_cursor_pages_terminate_for_every_limit`
- For current-tip queries, each required watermark MUST match the applied tip on the active chain. A shared consumer cursor cannot establish tweak coverage.
- `Indexer::block_tweaks` MUST read the independent tweak watermark and the requested height from one snapshot. The block hash and Taproot activation state MUST match the request.
- A missing or damaged tweak row at or below a matching watermark is an error, not an empty block. A successful read needs no block body or undo record.
- Proof: `crates/index/src/runtime.rs` (`tweak_queries_require_opt_in_and_the_current_applied_branch_without_rereading_inputs`).
- `DerivedIndexQueryEngine::with_snapshot` and `index_info` MUST gate every read with three conditions:
  - 1: The worker runtime MUST be healthy (neither `failed` nor `shutdown`).
  - 2: The applied tip loaded before snapshot creation MUST match the durable capability watermark (`IndexWatermark { height, hash }`) for every consumed capability.
  - 3: The runtime revision (`DerivedIndexRuntime::revision`) and the applied tip identity MUST remain identical before and after snapshot acquisition.
- A lagging, rebuilding, rolling-back, or concurrently advanced ordinary index MUST refuse with `TxQueryError::Retry` or `TxQueryError::Unavailable`. A tweak watermark mismatch returns `TweakIndexError::NotReady`.
- The engine MUST never return stale, unconfirmed, or torn rows.
- A body-store read failure is `TxQueryError::Storage`, not a missing body.
- `unspent_outputs` consumes the `ScriptLive` watermark only.
- The captured `ScriptLive` snapshot carries the coin payload directly and takes no live chain-transition lock or live UTXO read. The `script_live_takes_no_transition_lock` test proves that the listed coin value comes from the captured snapshot row payload and that no transition lock is acquired (`crates/index/src/runtime.rs`).
- History, script-live, and tx-lookup queries take no chain-transition lock.
- A missing locator under a ready matching watermark is unavailable.
- Exact script checks filter compact-prefix collisions.
- A required capability missing from configuration is `Unavailable` with a distinct disabled reason.
- A configured capability whose watermark lags is `Retry` (backfilling), never disabled.
- A query MUST retain at most one decoded block in its memo.
- Consecutive full-block reads at the same `(height, hash)` reuse it.
- An identity miss MUST evict the retained block before fetching another block.
- Evicted identities are read and charged again.
- Proof:
  - `crates/index/src/runtime/query.rs`: `block_memo_retains_only_the_latest_identity`
  - `crates/index/src/runtime.rs`:
    - `history_limit_counts_occurrences_not_heights`
    - `confirmed_history_serves_stored_occurrences_without_block_bodies`
    - `history_summary_never_consults_spender_rows`
    - `script_live_takes_no_transition_lock`
  - `crates/index/src/runtime/query/scripts.rs`:
    - `first_page_scan_work_is_constant_at_100_1000_and_10000_entries`
    - `cursor_page_continues_without_skipping_or_repeating`
  - `crates/wire/src/esplora/http.rs`: `script_work_limits_are_explicit_but_unavailable_indexes_remain_503`

### `IDX-04`: Selective reset preserves sibling readiness

- A corrupt capability watermark or a missing body on its rollback path can require a selective reset. The worker clears only the affected capability and backfills it from active history.
- A foreign namespace format requires recreation under `IDX-05`. A selective reset does not convert formats.
- Surviving sibling capabilities remain ready.
- Resetting and rebuilding `ScriptHistory` leaves `TxLookup` and `ScriptLive` online and serving while their watermarks match the applied tip.
- The same rule applies vice versa.
- A selective reset MUST preserve shared transaction directories while an unselected published capability uses them.
- Switching `full` to `utxo` resets only leftover persisted families.
- Dropping internal `TxLookup` when explicit `--txindex` is off resets only leftover persisted families.
- Configured families never rebuild as a side effect.
- `reset_capabilities` preserves the tweak rows and publication even when its mask selects `IndexCapabilities::ALL`.
- `reset_block_tweaks` removes only the tweak rows. It publishes an empty watermark with a new revision.
- An explicit `IndexWriter::reset_index` removes the tweak rows and publication in the same atomic batch that claims all ordinary capabilities. This applies even without the `silent-payments` build feature.

- Proof:
  - `crates/index/src/index/write.rs`:
    - `resetting_ordinary_capabilities_does_not_drop_tweaks_but_full_reset_does`
  - `crates/index/tests.rs`:
    - `script_index_reset_preserves_tx_lookup_and_shared_identity`
    - `tx_lookup_reset_preserves_script_history_directories`

### `IDX-05`: Restart reconciliation and schema version refusal

- The `data_dir/txindex` namespace maintains durable format versions and capability watermarks (`IndexWatermarks`, `ConsumerCursor`).
- Proof: The PR CI `test-crates node` lane runs `crates/node/crash_recovery_tests.rs::sigkill_around_a_durable_commit_replays_bodies_and_resumes_derived_indexes`. The test terminates the node before or after a durable spend commit, before index publication. It checks the saved transaction index watermark, replay to the durable head, and agreement with a clean node after two restarts. This also covers `IDX-03`, `RCV-02`, and `RCV-04`.
- A stored schema or format version foreign to this build MUST reset and rebuild the store per `docs/policies/db-migration.md`.
- The store MUST never perform an in-place migration.
- `IndexWriter::open` (`crates/index/src/index/write.rs`) accepts format 11 (`INDEX_FORMAT_VERSION_VALUE`) as the current durability marker only.
- This format provides newest-first history-occurrence rows with inverted heights, 43-byte live rows, 6-byte positions, transaction directory rows keyed by generation, transaction id prefix, and ordinal, and spend events keyed by generation, funding outpoint prefix, spending height, and spending ordinal.
- A change to an existing format 11 row requires a new durability marker. The optional tweak rows have their own version. Their absence does not invalidate a format 11 store.
- `IdxMeta` keys `bip352/ || height_BE4` hold version 1 tweak rows. Each row binds the height, block hash, parent hash, Taproot activation state and ordered transactions to a SHA-256 checksum.
- Each transaction stores its full id, compressed input key sum, input hash, 33-byte tweak and ordered `(vout, output key)` pairs. Equal keys at different output positions remain distinct.
- The reader MUST bound the encoded value by `TWEAK_ROW_BYTES` before it copies the row. It MUST bound the transaction and output counts before allocation.
- `UtxoMeta` key `00 42` holds the version, revision and optional tweak watermark. An absent publication means no coverage.
- Proof: `crates/index/src/types.rs` (`bounded_tweak_decoder_refuses_count_bombs_and_noncanonical_rows`, `tweak_decoder_refuses_noncurve_keys_and_nonscalar_input_hashes`) and `crates/index/src/index/write.rs` (`tweak_rows_preserve_duplicates_and_refuse_damaged_coverage`).
- An older namespace marker returns `IndexError::UnsupportedTxIndexFormatVersion`.
- In that case, worker startup MUST close the rejected store and recreate only its dedicated namespace before it opens the replacement store.
- An unversioned populated store and a valid interrupted full reset use the same path.
- A reset claim's high bit (`0x80`) marks a full reset. The remaining bits select ordinary capabilities; the full marker is valid only when all ordinary capabilities are selected.
- A full reset claim has no surviving tweak publication. An all-capability mask without the full marker is an ordinary reset and does not authorize namespace removal by itself. This reading also applies to claims written before the marker existed; an interrupted legacy full reset cannot be distinguished from an interrupted ordinary reset and therefore fails closed as ordinary.
- If a tweak publication survives, startup MUST resume the ordinary reset in the store. This rule includes a publication with an empty watermark.
- Proof: `crates/index/src/index/state.rs` (`interrupted_ordinary_reset_cannot_authorize_tweak_namespace_removal`, `reset_claims_distinguish_full_resets_without_tweak_publication`).
- Startup MUST publish and sync a `.txindex.reset` intent in the data root before it removes the namespace.
- A crash before fixed-name intent publication can leave an unpublished temporary file in the data root.
- Only the fixed `.txindex.reset` path with the expected intent contents authorizes namespace removal. An unpublished temporary file does not authorize removal.
- Reset recovery does not scan or delete arbitrary temporary files in the data root.
- A pending intent MUST complete recreation before the backend opens.
- Startup MUST remove and sync the intent only after the replacement store opens successfully. An unexpectedly missing intent at retirement MUST refuse publication.
- A failed or cancelled recreation MUST retain the intent for the next start.
- Startup MUST refuse an unknown intent and preserve its bytes.
- Recreation MUST refuse a namespace outside the named direct child of the data root or a namespace that is a link.
- A backend error or malformed reset claim MUST NOT authorize namespace removal.
- An abandoned opener MUST check cancellation before it starts a reset. This check includes generation revocation.
- No serving reader or writer can hold the replaced store.
- Startup recreation writes no deletion batches to the rejected store.
- Live capability resets retain the conditional purge and monotonic fences.
- Proof: `crates/index/src/runtime.rs` (`incompatible_populated_index_reopens_without_writing_obsolete_rows`, `surrealkv_incompatible_populated_index_reopens_without_writing_obsolete_rows`, `mdbx_incompatible_populated_index_reopens_without_writing_obsolete_rows`).
- Proof: `crates/index/src/runtime/startup.rs` (`pending_namespace_reset_completes_before_backend_open`, `unknown_namespace_reset_intent_preserves_files_and_refuses_open`, `namespace_reset_refuses_paths_outside_the_named_child`, `namespace_reset_refuses_a_link_to_another_directory`, `surrealkv_namespace_reset_refuses_a_link_to_another_directory`, `mdbx_namespace_reset_refuses_a_link_to_another_directory`, `backend_failure_does_not_authorize_namespace_reset`, `malformed_reset_claim_does_not_authorize_namespace_reset`, `cancelled_fresh_open_releases_store_and_retains_reset_intent`, `abandoned_open_cannot_start_a_late_namespace_reset`, `revoked_generation_cannot_authorize_namespace_reset`, `compatible_linked_namespace_opens_without_recreation`, `missing_reset_intent_after_fresh_open_is_refused`).
- A compatible namespace MAY open through a link. Only recreation requires a direct directory.
- With no pending intent, the configured backend can open a linked target to check its index format.
- A foreign format, an unversioned populated index, or a full reset claim MUST preserve the target rows and MUST NOT publish a reset intent through the link.
- Backend open can run normal engine recovery and can change engine files.
- The public worker-store open helpers MUST report `FullResetRequired` for a valid interrupted full reset claim. They do not own namespace removal. `IndexWriter::open` retains its in-store reset recovery.
- Offline `rebuild-index` MUST acquire the data directory lock before it checks reset intent or opens a backend. It MUST retain the lock until the rebuild or refusal ends.
- Proof: `tools/storage-convert/tests/rebuild_index.rs::rebuild_index_refuses_a_locked_data_dir_before_opening_backends` holds the lock, proves the existing rows and scratch state stay unchanged, and repeats the rebuild after release as the positive control.
- Offline `rebuild-index` MUST refuse a pending startup reset intent before it opens a backend. The node owns completion of that reset.
- Proof: `tools/storage-convert/src/rebuild.rs::pending_startup_reset_refuses_offline_rebuild_without_mutation`.
- Offline `rebuild-index` MUST check the transaction Merkle commitment of each canonical block before it decodes positional undo for that block. If a commitment check fails during preflight, the tool MUST keep the existing index.
- Proof: `tools/storage-convert/tests/rebuild_index.rs::rebuild_index_refuses_a_body_not_bound_to_its_header` changes a transaction without changing the header and checks that the tool keeps an existing index row.
- Offline `rebuild-index` MUST start `TxLookup` and `ScriptHistory` coverage at the executed prune frontier of `chainstate`. The published floor is then the floor that the worker uses for the same pruned history.
- Proof: `tools/storage-convert/tests/rebuild_index.rs::pruned_rebuild_starts_at_the_executed_prune_frontier`. The fixture spends coins from below the frontier in the frontier block and in the block above it, so the test reads the retained undo rows and checks the spend rows.
- Offline `rebuild-index` MUST NOT index an archived block below that frontier. The node treats the block as pruned, and the pruner can delete its undo row.
- Proof: `tools/storage-convert/tests/rebuild_index.rs::pruned_rebuild_starts_at_the_executed_prune_frontier`. The archive in this test keeps the blocks below the frontier.
- Offline `rebuild-index` MUST refuse an archive that does not hold every canonical block from the frontier to the durable head. Pruning does not explain that gap. The refusal MUST name the height and hash of the missing block and the frontier height.
- Proof: `tools/storage-convert/tests/rebuild_index.rs::pruned_rebuild_refuses_a_missing_block_at_the_frontier`. `tools/storage-convert/src/rebuild.rs::missing_canonical_block_names_its_height_and_the_frontier` checks the refusal fields with and without a pruned prefix.
- Offline `rebuild-index` MUST refuse a `chainstate` whose executed prune frontier is above the durable head. The frontier-to-head range is then empty, and a walk from the head would pass below the frontier.
- Proof: `tools/storage-convert/tests/rebuild_index.rs::pruned_rebuild_refuses_a_frontier_above_the_durable_head`.
- Offline `rebuild-index` MUST publish `CompactFilters` only when the frontier is height zero. A pruned suffix has no trusted preceding filter header. For that suffix, the rebuild MUST omit filter rows, filter generation metadata, and the filter watermark.
- Proof: `tools/storage-convert/tests/rebuild_index.rs::pruned_rebuild_starts_at_the_executed_prune_frontier` omits all three for a pruned suffix. `tools/storage-convert/tests/rebuild_index.rs::rebuild_index_generation_opens_on_the_node_path_without_writes` publishes the filter watermark when the frontier is height zero.
- Format 9 spend rows omitted events when funding creation was outside retained coverage. An owner-local rebuild from retained canonical blocks and undo is required to recover those events; row conversion cannot recover missing events.
- This cutover changes only the index durability marker, not `CURRENT_SCHEMA`. There is one current reader and writer, with no dual reader or in-place conversion.
- Selective reset under `IDX-04` covers corrupt watermarks, not versions.
- Reset recovery accepts only current 17-byte claims and 9-byte Idle states.
- Idle versions MUST remain monotonic generations to prevent ABA races.
- Obsolete or malformed claims return `InvalidResetMarker` without modifying derived rows.
- The worker reports failure through its existing startup boundary.
- The store opens only the canonical 43-byte ScriptLive table.
- Store-level open MUST refuse an incompatible declaration, empty or populated, without changing data. Worker startup then owns namespace recreation as specified above.
- An operator who preserves an incompatible index MUST rebuild into a separately named directory, with no live-row conversion.
- Current writers emit position values only for nonempty transaction groups.
- Queries MUST reject empty values as corrupt derived state.
- They emit a storage error that directs a rebuild of the derived index.
- Other invalid or mismatched positions retain full-block verification for collision and correctness handling.
- Proof: `empty_position_rows_are_refused_before_body_reads`, position-mismatch and full-block tests in `runtime.rs`, and `crates/index/tests.rs`.
- Proof: `crates/index/tests.rs` (`wrong_format_version_refuses_open`) and `crates/index/tests.rs` (`format_5_marker_refuses_and_rebuilds_the_derived_store`) check foreign-marker refusal and the owner-local rebuild; `tools/storage-convert/tests/rebuild_index.rs` (`rebuild_index_resets_derived_rows_and_stamps_the_current_format`) checks the rebuild stamps the current format marker.
- On node startup, index workers read persisted watermarks and reconcile against `Chainstate::chain_snapshot()` through `NodeState::chainstate()`.
- A watermark that is an ancestor of the restored tip connects forward.
- A watermark on an abandoned branch rolls back to the common ancestor and connects forward to the active tip.

### `IDX-10`: Atomic commit durability and recovery

- `IndexWriter` is the sole owner of index mutations.
- `commit_block` prepares the selected ordinary rows and commits them with their capability watermarks in one store batch.
- `commit_block_tweaks` commits one block row and advances its own watermark in one durable batch. Even a block without eligible transactions has a row.
- Each tweak write MUST compare the reset state and the previous tweak publication. It increments the tweak revision without changing ordinary watermarks, revision or consumer cursor.
- Proof: `crates/index/src/index/state.rs` (`stale_tweak_publication_cannot_cross_empty_reset_or_namespace_reset`) and `crates/index/src/index/write.rs` (`tweak_reorg_and_failed_commits_leave_sibling_publications_intact`).
- A successful return from either commit is its commit point.
- Success implies rows and watermarks are durable per the atomic-write guarantee of the store.
- Callers MUST treat a failed commit as ambiguous.
- Callers MUST NOT retry blindly or mutate index column families themselves.
- The index worker re-reads the persisted watermark.
- The worker then retries from the last confirmed contiguous height, or resets and rebuilds the affected capability.
- Storage errors are non-retriable by the indexing worker after supervision marks it failed.
- Recovery and rebuild logic owns the reset decision.
- A crash before the atomic batch is visible leaves previous watermarks and rows intact.
- A crash after visibility leaves both the rows and the watermark.
- Partial rows without the corresponding watermark are not queryable and reconcile on restart.

#### Physical reclamation after a commit

- A range delete makes rows invisible to new views. Compaction MUST preserve each open snapshot. It MUST NOT publish or retire a generation.
- RocksDB applies deletion pressure to `TxDir`, `SpendDir`, `ScriptDict`, `ScriptPost`, `ScriptStats`, `Filters`, and `IdxMeta`. It marks a table for compaction at 1,024 point deletes in a 4,096-entry window or a delete ratio of 25%. It requests a memtable flush at 16 range deletes.
- After a successful batch, RocksDB requests compaction for the retired generation ranges. It combines only adjacent or overlapping requests in the same family. Each request covers at most 16 generation IDs. The bounds are big-endian 64-bit prefixes, with the upper bound excluded. Other key formats and wider ranges use only automatic engine maintenance.
- Each batch that deletes the generation-zero range or a range of tail logs counts as one cut. Every eighth cut in one open store requests compaction of `[0, 1)` in the six generation families and `[tail/log/, tail/log0)` in `IdxMeta`. A direct range delete requests compaction immediately within the same limits.
- The store releases its write lock before nonexclusive manual compaction. The caller waits for the engine call. A maintenance request does not change the commit result. The bounds limit the requested key ranges, not the size of overlapping files, the duration of the call, or the time to remove obsolete files.
- Proof: `crates/storage/src/rocksdb_impl.rs` (`dense_point_deletes_reclaim_filter_ssts_without_a_manual_cut`, `retired_generations_reclaim_live_ssts_and_preserve_snapshot_rows`, `tail_cuts_reclaim_filter_and_log_ssts_without_crossing_live_keys`).

### `IDX-09`: Canonical electrs row cardinality

- A committed block emits one header row.
- It emits one transaction row per indexed transaction.
- For `ScriptHistory`, it emits one occurrence per `(script, height, transaction)` without duplicate hash-prefix rows.
- Script history includes an empty script; only an OP_RETURN script is excluded.
- Pinned tests in `crates/index/tests.rs` (`index_roundtrip` and `script_history_occurrences` modules) own these cardinalities.
- `NodeState::open` restores the authenticated checkpoint.
- It then replays the certified committed suffix from canonical block files and undo records (`docs/contracts/recovery.md`).
- `start_node` (`crates/node/src/lifecycle.rs`) calls `NodeState::start_index_workers()` only after replay finishes.
- Index workers therefore reconcile against a restored active chainstate.

### `IDX-06`: Reorganization rollback and forward reconciliation

- Reorganizations reconcile asynchronously across the chain-event seam (`docs/contracts/chain-events.md`).
- `ChainFollowers` invokes `DerivedIndexRuntime::wake()` after each committed connect or disconnect.
- The worker reconciles tweaks separately from ordinary capability groups. It starts at genesis or the first height after the tweak watermark.
- After genesis, each block MUST extend the published hash. The worker pairs the matching block body with committed spent outputs. For historical replay it reconstructs those outputs from the block and undo.
- Missing required history stops tweak progress before the gap. It does not reset ordinary indexes.
- `rollback_block_tweaks` checks the current watermark and the stored parent identity. It deletes the disconnected row and rewinds the watermark atomically, without a body or undo read.
- Proof: `crates/index/src/runtime.rs` (`tweaks_resume_from_their_own_mark_and_rewind_replaced_hashes`, `tweaks_use_live_prevouts_but_require_the_matching_body`).
- Disconnect walk: height-keyed rows (transaction position rows) are removed using per-block watermark identity records.
- This walk deletes exactly the rows contributed by each disconnected block from the tip down to the common ancestor.
- Rollback depth is watermark height minus common ancestor height.
- When ordinary rollback depth exceeds `txindex::DEFAULT_ROLLBACK_REBUILD_CUTOVER` (100,000 blocks), the worker routes to `reset_capabilities`.
- It backfills forward instead of running a long block-by-block rollback.
- Proof: `crates/index/src/runtime.rs`:
  - `index_ahead_of_restored_tip_is_reported_once_and_rewound`
  - `deep_rollback_rebuilds_and_publishes_rebuild_phase_until_caught_up`
- Connect walk: the worker loads bodies from `BlockBodyStore`.
- It constructs bounded forward batches (`PreparedBatchLimits`).
- It commits row mutations and updated watermarks in a single atomic store batch per block or block chunk.
- Live deletes anchor on authoritative undo scripts of the block.
- Same-block create and spend pairs cancel before the anchor is consulted.
- Live inserts use the same admission predicate as the UTXO set, including OP_RETURN, oversize-script, and genesis exclusions.
- Enabled ordinary capabilities whose next height is equal form one forward group.
- Groups MUST never mix capabilities with different next heights.
- The lowest group runs first.
- A height that waits for historical facts (`SNP-08`) has an absent body.
- A body can be absent from the next window (up to 256 bodies) of the group with no rows retained by that leg.
- In that case, the same pass tries the next higher start height, at most once per distinct start.
- The skipped leg wrote nothing, so the pass keeps the fence and captured watermarks.
- No cursor or queue outlives the pass.
- The next pass tries the lowest group first and resumes as soon as its body exists.
- Rows already retained by the leg answer `Buffered` instead.
- They commit at their original deadline.
- Only a later pass, with nothing retained and a fresh fence and watermark capture, may reach another group.
- A pass ends immediately and is never skipped on any of these conditions:
  - a stop request
  - a rejected or stale commit
  - a deferred or revoked history grant
  - a pruned-history answer
  - an undo-anchor failure
- When every group that still needs rows waits on an absent body, the pass reports `Stalled`.
- The worker retries after one quiet period (`IDX-08`) without needing a wake.
- It MUST never report caught-up or publish the cursor, and does not loop on progress.
- A group that reaches the tip while a lower group is owed rows keeps its rows and watermark.
- Each capability query gates on its own watermark (`IDX-03`).
- Full history stays not-ready until its watermark and coverage floor satisfy readiness.
- Undo anchors and admission order:
  - The worker reads bounded body and undo bytes before it starts Rayon projection work. `ScriptHistory`, `ScriptLive`, and `CompactFilters` decode the undo anchor for their prepared block. Within an ordinary group, only `TxLookup` does not need undo.
  - The node uses the existing Rayon pool and the CPU permit table in `BUD-04`. With no permit, live preparation starts no new work.
  - The anchor is dropped after its block's rows are prepared.
  - The `IndexBuilder` owner admits one empty-batch maximum replay independently of ordinary preparation-window targets.
- Before admitting any block of a window, the worker reads outcomes in height order for anchor failures.
- The lowest-height anchor failure decides the outcome.
- A missing or unreadable record follows `IDX-07`.
- Any other failure, including a failed undo read, fails with its own error and resets nothing.
- Without an anchor failure, preparation results are consumed in height order.
- Blocks before a preparation failure are admitted and commit when the batch fills.
- The failure then surfaces unchanged.
- Peak resident memory of these stages is unmeasured.
- Ordinary read-ahead is bounded by count and bytes. The `IndexBuilder` charge covers overlapping raw bytes, decoded structures, undo, and row construction; it does not certify a process resident-memory bound.
- Proof (all in `crates/index/src/runtime.rs`):
  - forward-group scheduling:
    - `absent_prefix_body_holds_back_only_its_own_group`
    - `awaited_historical_facts_hold_back_only_their_own_group`
    - `shutdown_after_an_absent_body_does_not_run_a_higher_group`
    - `deferred_history_grant_does_not_run_a_higher_group`
    - `retained_prefix_commits_before_any_group_switch_and_never_outlives_a_fence_change`
    - `run_loop_commits_a_retained_prefix_and_retries_an_absent_body_without_a_wake`
  - undo anchors and admission order:
    - `script_live_undo_gap_pauses_the_group_and_resumes_to_bulk`
    - `anchor_failure_outranks_an_earlier_preparation_failure`
    - `preparation_failure_keeps_its_height_after_committed_successes`
- If a rival reorg or tip extension occurs during batch preparation, atomic commit detects watermark divergence.
- The worker discards the stale prepared batch and re-plans from the new active tip on the next pass.

### `IDX-07`: Error isolation and supervised rebuild

- A required block body can be missing during rollback (for example an abandoned-branch block pruned before rollback completed).
- When the selection contains `ScriptLive`, the worker marks only `ScriptLive` unavailable and continues without a reset. Otherwise the worker resets the caller's selected capabilities and rebuilds them from the active chain, not the tail-expanded group.
- A missing or unreadable undo record affects `ScriptHistory`, `ScriptLive`, and `CompactFilters`.
- On the forward path, the worker pauses at the height before the gap and resets nothing.
- `TxLookup`, `ScriptHistory`, and `CompactFilters` pause as one tail group. `ScriptLive` pauses below the gap at its own watermark.
- The pause clears when the undo record returns, and the worker resumes to the active tip.
- On the rollback path, the worker resets `ScriptLive` and replays the complete retained history through the body and undo worker path.
- If that history is unavailable, only `ScriptLive` becomes `Unavailable`, while worker and sibling indexes continue.
- `TxLookup`, `ScriptHistory`, and `CompactFilters` roll back as one tail group.
- A rollback of one tail-bound capability at a height moves every tail-bound capability at that height with it.
- The group releases the shared header identity unless an unselected capability still holds a watermark at or above that height.
- A second rollback for an already-moved group member is refused.
- `TxLookup` rollback needs only the block body, but it rewinds the whole tail group with it.
- When the rollback group includes `ScriptLive` and its spent-script anchor is missing, `ScriptHistory` and `CompactFilters` in the group become unavailable for this run.
- Their durable rows and watermarks are preserved, and their queries refuse with a typed unavailable cause.
- `CompactFilters` becomes unavailable for this run, because a current UTXO snapshot cannot recreate spent scripts for historical filters.
- Its durable rows and watermark are preserved.
- Its queries refuse requests and its status reports unsynced.
- Sibling indexes and validation continue.
- The operator restores required history and restarts the node to retry the unavailable capability.
- An undo read that fails with a storage error is not an absent record.
- A backend read error during a check of a recorded forward undo gap keeps the gap paused. The worker checks the gap again later.
- A storage error from an undo read during forward replay or rollback stops the worker and does not reset indexes.
- When `ScriptLive` has no watermark after restoration or reset, the worker uses complete retained-history replay if available, and otherwise reports `Unavailable`.
- Only the offline snapshot import seeds `ScriptLive` from a verified UTXO artifact (`IDX-13`). The worker does not request artifacts.
- The writer checks the reset state, ordinary revision and all ordinary capability watermarks for each seed batch and watermark stamp.
- The worker writes the watermark only with the last batch.
- Without that watermark, partial rows are never queryable.
- No live-UTXO fallback or on-demand checkpoint is permitted.
- Index workers execute in supervised threads under `catch_unwind`.
- A fatal storage failure or panic marks the worker as failed (`publish_failed`) and stops the worker.
- Block validation, UTXO commits, and chainstate progress continue without interruption.
- The apply path MUST never depend on index writes.
- Proof:
  - `crates/index/src/runtime.rs`:
    - `blocked_open_abandonment_detaches_and_poisons`
    - `shutdown_during_open_joins_helper_releases_lock_and_leaves_namespace_reusable`
    - `open_timeout_publishes_error_not_infinite_spin`
  - `crates/index/src/runtime.rs`:
    - `unusable_worker_makes_queries_unavailable`
  - `crates/index/src/runtime.rs`:
    - `undo_read_failure_is_not_a_missing_undo`
    - `missing_undo_pauses_the_tail_group_and_resumes_to_bulk`
    - `rollback_without_undo_preserves_script_history_and_rewinds_siblings`
    - the `IDX-06`/`IDX-07` anchor and reseed tests cited above
    - `unavailable_filter_history_preserves_sibling_indexes_and_filter_watermark`
  - `group_rollback_releases_identity_and_refuses_a_second_member` in `crates/index/tests.rs`

### `IDX-11`: Portable index bundle

- Request: a bundle operation is an explicit one-shot request.
- CLI `--index-bundle-import <dir>` (env `BITCOIN_RS_INDEX_BUNDLE_IMPORT`, configuration `index_bundle_import`) requests a restore.
- CLI `--index-bundle-export <dir>` (env `BITCOIN_RS_INDEX_BUNDLE_EXPORT`, configuration `index_bundle_export`) requests an export.
- Neither option has a default, and `bitcoin.conf` cannot set either option.
- Configuration validation refuses a request that sets both options.
- Validation also refuses a request without `--txindex`, or with a blank or NUL-bearing directory.
- Validation opens no path.
- Existence and permissions are checked only when the request runs.
- `NodeState` turns the resolved fields into one `IndexBundleDirective`.
- The index worker runs the directive once, after store open and before the first reconcile pass.
- The node does not exit after the request.
- The request is not stored and nothing removes the option.
- The operator removes the option after the run.
- A later start that still sets the option runs the request again.
- Format identity: a bundle is a directory with `txlookup-v1.dat` and `manifest.json`.
- The worker writes `manifest.json` last.
- The manifest carries `format` = `bitcoin-rs-index-bundle` and `version` = 1, and denies unknown fields.
- A manifest larger than 1 MiB is refused unread.
- The manifest binds:
  - the network
  - the genesis hash
  - the base (height, hash, chainwork, cumulative transaction count)
  - the index format version
  - one `tx_lookup` coverage entry with its first covered height (`floor`)
  - one artifact (name, SHA-256, byte length, record count).
- The base MUST carry `validated: true`.
- Restore does not read `index.mode`.
- Export sets `index.mode` to `full` when its worker enabled `ScriptHistory`, and to `utxo` otherwise.
- The artifact has a 73-byte `BRSIXART` header repeating the family, artifact version, index format version, network magic, and base.
- Each record is `txid (32 bytes) || height (4 bytes, big-endian) || count (1 byte) || count x 6-byte TxPosition`.
- Records carry full transaction ids in strictly ascending `(txid[..8], height, txid[8..])` order, never raw key-value rows.
- Transaction ids sharing an 8-byte prefix inside one block fold into one stored row on restore.
- Coverage: a bundle carries the `TxLookup` family only, as the `TxConfirmed` rows of one snapshot at the applied tip. The bundle manifest refuses `ScriptHistory` (`UnsupportedCapability`, `portable/manifest.rs`), distinct from supported standalone `ScriptHistory` artifact writing (`write_script_history_artifact`) and attachment (`attach_script_history_artifact`).
- Export is a cursor-resumable page stream. Concatenated pages equal one full export.
- `ScriptLive` is never a bundle capability and is never reseeded from the live UTXO set.
- After restore or reset, `ScriptLive` replays complete retained history or reports `Unavailable` (`IDX-07`). Only the offline snapshot import seeds it from a verified UTXO artifact (`IDX-13`).
- `CompactFilters` is not a bundle family.
- A bundle carries no block bodies, undo records, or chainstate.
- Export publishes a manifest only when all required conditions hold:
  - `TxLookup` is enabled (`TxLookupDisabled`).
  - The destination holds no `manifest.json` (`ExistingBundle`), using create-new semantics that never overwrite a file.
  - The `TxLookup` watermark equals the applied tip exactly.
  - A block body source exists.
  - The base block is not marked invalid (`NotReady`).
  - A request running before the first reconcile pass refuses a lagging index instead of catching up first.
  - The snapshot watermark equals the fenced watermark at capture, and fenced watermarks stay unchanged after streaming (`Stale`).
  - Every stored position resolves, through the active-chain block body at row height, to a transaction whose id carries the row prefix.
  - An absent body returns `BodyUnavailable`.
  - Any other mismatch returns `SourceRow`.
- Export fsyncs the artifact, fsyncs the directory, and then publishes the manifest with create-new, fsync, and a directory fsync.
- Directory sync is a no-op off Unix.
- A failed, stale, or cancelled export removes created files newest first (manifest before artifact) through `Publication` in `portable/export.rs`.
- Each removal is followed by a directory sync.
- The artifact is removed only after manifest removal is durable.
- When durability cannot be established, the artifact is left in place to avoid a surviving manifest that names a missing artifact.
- Restore validation completes before any write.
- Faults are reported in this order:
  - manifest fields
  - artifact length
  - SHA-256, artifact header
  - record framing and order
  - chain identity
  - a fresh `TxLookup`
  - locator mismatch.
- Chain identity requires:
  - the same network
  - the same index format version as compiled code (a different version is refused; the bundle is not a migration path, see `../policies/db-migration.md`)
  - an applied tip
  - a base at or below that tip
  - the same genesis hash
  - the base hash at the base height on the ancestry of the applied tip
  - equal chainwork and cumulative transaction count at the base.
- The count at the base is the count in the block tree of the receiver when the tree holds one.
- Restart restores the cumulative count on the applied tip only.
- A base below the tip is therefore usually uncounted.
- The count is then the count of the nearest counted node at or above the base minus the transaction count of every block above base up to that node.
- Each block is read through the block body source (its metadata when present, else the whole body).
- Nothing comes from the manifest.
- An underflow refuses (`Identity`).
- Cost is one body read per block from base to that node, polled for cancellation.
- A chain with no counted node from base up to the tip is refused (`Identity`).
- Without a counted anchor, the node cannot establish the exact cumulative count.
- Absent bodies trigger the withhold behavior described below.
- Export needs no body reads because its base is the applied tip.
- Restore requires a fresh capability and refuses (`NotFresh`) only when `TxLookup` already has a watermark.
- Restore never resets a ready index.
- `TxConfirmed` rows without a `TxLookup` watermark are leftovers of an interrupted import.
- A reset of the `TxLookup` capability clears those rows before import writes.
- Restore checks no other capability state.
- Record framing requires:
  - declared record count and payload length
  - no trailing bytes
  - one to 255 positions per record
  - heights inside `[floor, base]`
  - strictly ascending, non-overlapping, non-empty positions inside one serialized block of at most 4,000,000 bytes.
- Every record resolves through the block body of the receiver at the recorded position.
- The full 32-byte transaction id MUST equal the recorded id.
- A prefix match never resolves a locator.
- The first terminal locator outcome in record order decides:
  - a mismatch found before an unavailable body is a refusal (`Locator`)
  - an unavailable body found first withholds the bundle.
- When the receiver has no block body source, the bundle is withheld, not refused.
- When a body needed by a locator or count derivation is absent or pruned, the bundle is withheld, not refused.
- In withhold cases, restore writes nothing, logs a warning, and normal backfill proceeds.
- Any identity refusal is reported before a withhold.
- Restore apply:
  - Locator validation and row import MUST create the configured scratch root before they create temporary work directories.
  - Scratch creation failures return the existing I/O refusal with the failing path.
  - Each phase removes its temporary work directory when it finishes.
  - Proof: `crates/index/tests.rs` (`export_then_restore_serves_the_same_queries_as_backfill`) starts with no receiver scratch directory, checks restored queries against backfill, and checks that temporary directories are removed.
  - The import collects the receiver's 80-byte header for every height from 0 to the base (from its block tree, not the bundle) and writes missing headers into `BlockHeaders` during attachment.
  - The import decodes the artifact into spill runs, orders the records, and passes them with a `tx_lookup_seal` to `attach_streamed_tx_lookup`.
  - `stage_streamed` merges the spill runs and ingests the sorted `ColumnFamily::TxDir` rows via `ingest_sorted` under a new segment generation id.
  - The sealing commit that writes the format marker, missing headers, segment metadata, floor, and watermark is a single ordinary fenced write (`commit_ordinary`).
  - The `TxLookup` watermark (base height and hash) and floor are written only in the final commit.
  - The watermark appears with that commit or not at all.
  - The apply pass hashes the artifact again and aborts before final commit if bytes differ from validated bytes.
- A failed or interrupted apply leaves rows without a watermark, and queries refuse the capability.
- A failed attempt clears those rows at once when the capability still has no watermark.
- On every start with `TxLookup` enabled, `reset_interrupted_import` clears `TxConfirmed` rows that have no `TxLookup` watermark before bundle requests or derivations run.
- After restore, reconciliation proceeds as for any capability with a watermark.
- A forward pass starts at watermark height plus one.
- Failure handling:
  - A refused request is logged at error level and ordinary reconciliation proceeds.
  - A one-shot setting left in place, a lagging export, or a bad bundle never keeps the index from reaching the tip.
  - Only a writer or reader failure (`IndexBundleError::Index`) fails the index worker.
  - Validation and chainstate progress continue as in `IDX-07`.
  - Shutdown during the request stops the worker (`Cancelled`).
  - The request polls for cancellation every 4,096 records or heights.
- Non-claims:
  - No bundle carries `ScriptHistory`, `ScriptLive`, or `CompactFilters` rows; bundle manifest validation refuses `ScriptHistory` (`UnsupportedCapability`, `portable/manifest.rs`), while standalone `ScriptHistory` artifact export (`write_script_history_artifact`) and attachment (`attach_script_history_artifact`) remain supported.
  - An operator who needs those indexes builds them through `IDX-01` or attaches a standalone artifact.
  - The bundle carries no signature.
  - The SHA-256 checksum detects changes between artifact and manifest, and is not authentication.
  - Restore binds each record to the chain of the receiver by locator check, not exporter identity.
  - Restore proves that every present record resolves in the receiver chain.
  - When every covered body is available, restore proves none is missing.
  - The per-height record count MUST equal the receiver transaction count or the bundle is refused before any write.
  - An absent or pruned covered body withholds restore instead of proving completeness.
  - This clause makes no performance, interoperability, or cross-version claim.

### `IDX-12`: Historical prefix queries (one-shot, server-selected)

This clause owns historical-prefix consistency.
The embedding surface exposing it is linked from [embedding.md](embedding.md).
That document gives consumer usage and defers to this clause for every consistency rule.

- Additive surface: three synchronous `Node` operations read confirmed history at a server-selected covered prefix.
- Each operation returns its answer qualified by the prefix it was proven against:
  - `transaction_at_prefix(&self, txid: &Txid) -> Result<Answer<Option<(u32, Tx)>>, TxQueryError>`
  - `script_history_at_prefix(&self, script: ScriptHash) -> Result<Answer<ScriptIndexSnapshot>, TxQueryError>`
  - `spender_at_prefix(&self, outpoint: OutPoint) -> Result<Answer<Option<SpendingRecord>>, TxQueryError>`
- New public types live in `bitcoin_rs_index::query_api` (already public; no re-export is added):
  - `CoveredPrefix { floor: u32, height: u32, hash: Hash256 }`
  - `Answer<T> { value: T, block_hash: Hash256, height: u32, coverage: CoveredPrefix, verification_state: VerificationState }`
  - `TxQueryError { Retry(RetryReason), Unavailable(TxUnavailableCause), ExpiredView, Storage(CompactString) }`
- `CoveredPrefix.hash` is the full chain hash at `height`.
- `floor` is the lowest provable height (`0` means genesis, positive means a pruned prefix).
- `Txid`, `Tx`, and `OutPoint` are `bitcoin_rs_consensus::primitives` types.
- `Hash256` is `bitcoin_rs_consensus::primitives::Hash256`.
- `CompactString` is `compact_str::CompactString`.
- `ScriptHash`, `IndexCapability`, `ScriptIndexSnapshot`, and `SpendingRecord` keep their existing paths.
- `TxQueryError` changes shape rather than adding a separate retry API, while `TxUnavailableCause` changes additively:
  - `TxQueryError::Retry` changes from a unit variant to `Retry(RetryReason)`. `TxQueryError` also gains `ExpiredView`.
  - `RetryReason::MissingAppliedTip` means that no applied tip was available at capture.
  - `RetryReason::PendingCapabilityCoverage(IndexCapability)` identifies the required capability whose coverage is not ready.
  - `RetryReason::TipMoved { expected_revision, current_revision }` reports a runtime revision or applied-tip change during an index-progress read.
  - `expected_revision` and `current_revision` carry projection runtime revisions, or mempool sequences on the mempool-backed route.
  - `ExpiredView` marks a view whose generation was replaced or revoked or whose lifetime ended.
  - `TxUnavailableCause` gains `OutsideCoverage { declared_floor_or_tip }`.
  - `Retry` displays its reason. `Unavailable` and `Storage` keep their display formats.
- Matchers match the variant, never the rendered string.
- Per-call capabilities: each call consumes only the capabilities its answer depends on.
- `transaction_at_prefix` needs `TxLookup` only.
- Nodes with transaction indexing only serve it without `ScriptHistory`.
- `script_history_at_prefix` and `spender_at_prefix` need `ScriptHistory`.
- A disabled required capability returns `Unavailable(CapabilityDisabled)`, preserving typed visibility.
- One serving view, server-selected anchor:
  - Each call captures one serving view with an applied epoch (`AppliedEpoch { hash, height, runtime_revision }`), a generation id, and required capability coverage.
  - In `AppliedEpoch`, `hash` and `height` identify the captured applied tip.
  - `runtime_revision` is the projection wake generation, not a durable chain commit.
  - The capture reads the revision and applied tip before opening the DB snapshot.
  - It reads the required watermarks and floors from that snapshot and keeps the snapshot for the whole answer.
  - Every row the answer reads comes from that captured snapshot, so a shallow tail rewrite inside one answer is never observed.
  - The call checks worker health before and after the read.
  - The three prefix calls take no client anchor parameter and no cursor.
  - The exact-tip `confirmed_history_page` is the one keyset-paged read.
  - Its cursor is `(height, transaction position)` and is bound to the view that issued it.
  - `history_cursor` resolves an `API-09` transaction id to that cursor.
  - Each page reads the captured snapshot.
  - Current-tip endpoints MUST require each capability watermark to match both the captured applied-tip height and hash.
  - If a required watermark does not match, these endpoints return `Retry(PendingCapabilityCoverage(capability))`.
  - Embedded prefix reads keep watermark-pinned coverage.
  - If a watermark hash differs from the captured applied chain at its height, capture returns `Retry(PendingCapabilityCoverage(capability))`.
  - Independent calls never share an anchor automatically: each returns its own prefix.
  - Callers composing answers compare the returned `floor`/`height`/`hash` metadata themselves.
- Floor and range:
  - `floor` equals the maximum consumed floor for the call.
  - Only rows in `[floor, anchor]` on `chain(anchor)` are read.
  - A point lookup that sees only rows below `floor` returns `Unavailable(OutsideCoverage { declared_floor_or_tip: floor })`.
  - Coverage starting above the applied tip returns `Unavailable(OutsideCoverage { declared_floor_or_tip: floor })`.
  - Record identity and position verification and existing query budgets apply unchanged.
  - Historical queries take no live-UTXO or chain-transition lock.
- Post-read freshness:
  - After the read, the call checks health again.
  - The answer keeps its captured epoch; there is no post-read anchor recheck.
  - The serving view stops serving when its generation is replaced or revoked, or when its 60 second lifetime ends; the call then returns `ExpiredView`.
  - If the applied tip is absent at capture, the call returns `Retry(MissingAppliedTip)`.
  - If a required published capability has no watermark in the captured snapshot, the call returns `Retry(PendingCapabilityCoverage(capability))`.
  - Rebuilds do not spin on `Retry`.
- Scoped absence, no mempool:
  - Absence without rows below `floor` means "not present in `[floor, anchor]` on `chain(anchor)`", never a global claim.
  - Historical calls read the confirmed index only.
  - Mempool contents are never merged in.
- Duplicates keep existing order:
  - Prefix-bounded scans still return transaction rows in ascending height order.
  - Each candidate is verified against the chain hash at its height through the positioned-then-full-block ladder.
  - `transaction_at_prefix` reports the earliest verified occurrence on `chain(anchor)`.
  - Unverified rows on other branches, prefix collisions, and corrupt positions are skipped and never reported.
- Positive-floor split (shared context with `IDX-02`):
  - History occurrence rows are keyed by script, so spends of below-floor funding outputs are visible at their height.
  - The history snapshot that `script_history_at_prefix` returns also carries funding outputs with value and output index.
  - Funding rows below `floor` are not provable.
  - Full `script_history_at_prefix` answers stay unproven on a positive floor and return `Unavailable(HistoryUnproven { floor })`.
  - Standalone `spender_at_prefix` takes the exact `OutPoint`.
  - Its spender rows are keyed directly by outpoint prefix and height and verified per candidate.
  - When a covered funding occurrence is present, the latest canonical occurrence of its exact txid bounds the current outpoint lifetime. Earlier-lifetime spends are excluded; later transactions in the funding block remain eligible. These candidates belong to `ScriptHistory` and do not require `TxLookup`.
  - Funding selection MUST compare the full transaction id and recorded block hash from the transaction directory against `chain(anchor)`. It MUST NOT require the funding body. The metadata scan charges every examined row and encoded byte to the query budget, including rows outside the published scope.
  - Missing covered funding leaves the lower bound unknown and MUST NOT suppress a verified covered spend or require a below-floor funding body. A scoped `Ok(None)` means no verified spend in the covered current lifetime when its creation is known, or in `[floor, anchor]` otherwise; it does not prove that the outpoint exists.
- Unchanged and not added:
  - Strict `ScriptLive` reads, current Core RPC handlers, compact-filter serving, and existing exact-tip methods keep their behavior.
  - Index reads stay synchronous and bounded.
  - Esplora consumes `confirmed_history_page` pages for `/txs/chain`.
  - The index owns no HTTP route.
  - The prefix query interface adds no independent durable format; it uses the format 11 outpoint spend-event representation in `IDX-02` and the rebuild policy in `IDX-05`. It adds no runtime, framework, persistent query state, full-scan compatibility path, or arbitrary historical anchor.
- Error shape:
  | Case | Result |
  |---|---|
  | No applied tip at capture | `Retry(MissingAppliedTip)` |
  | Required published capability has no watermark in the captured snapshot | `Retry(PendingCapabilityCoverage(capability))` |
  | Required watermark hash differs from the captured applied chain at its height | `Retry(PendingCapabilityCoverage(capability))` |
  | Required watermark differs from the applied tip on a current-tip endpoint | `Retry(PendingCapabilityCoverage(capability))` |
  | Runtime revision or applied-tip identity changes during an index-progress read | `Retry(TipMoved { expected_revision, current_revision })` |
  | View whose generation was replaced or revoked, or whose lifetime ended | `ExpiredView` |
  | Point lookup with rows only below `floor` | `Unavailable(OutsideCoverage { declared_floor_or_tip: floor })` |
  | Coverage starting above the applied tip | `Unavailable(OutsideCoverage { declared_floor_or_tip: floor })` |
  | Positive floor on full script history | `Unavailable(HistoryUnproven { floor })` |
  | Row, scan, body-read, and body-byte budgets, truncated scans, `BlockBodyMissing`, disabled capability, worker failure/stop, missing authority, lifecycle causes | `Unavailable(...)` with the identical variant |
  | Snapshot-open and body-read storage failures | `Storage(...)` |

Proof: `crates/index/src/runtime/query/scripts.rs::spender_uses_indexed_creation_when_funding_body_is_pruned` checks both spender APIs, full transaction identity, canonical block hashes, and zero funding-body reads. `crates/index/src/runtime.rs::spender_at_prefix_distinguishes_recreated_outpoints_with_pruned_creation_bodies` checks the current outpoint lifetime when creation bodies are pruned. `crates/index/src/segment/read.rs::funding_transaction_rows_preserve_full_identity_and_bound_all_scopes` checks full identity, encoded-byte accounting, and aggregate row limits across scopes, including excluded rows.

### `IDX-13`: Index coverage from a trusted state snapshot

- This clause applies only to a snapshot that carries index coverage. A snapshot without index coverage attaches no index, seeds nothing, and `ScriptLive` follows `IDX-07`.
- The snapshot import attaches `TxLookup` and `ScriptHistory` only after it binds the base hash, the chainwork and the chain transaction count to the assembled chain.
- A snapshot carries no `TxLookup` artifact. The import builds it from the restored block bodies and attaches it. Thus each locator agrees with the restored layout.
- The import seeds `ScriptLive` from the verified UTXO artifact at the anchor. This offline import is the only source that seeds `ScriptLive` from a snapshot. No live-UTXO fallback exists.
- Each attached capability has its watermark at the anchor and its floor at 0. After startup, ordinary reconciliation continues from the anchor.
- `CompactFilters` is not in a snapshot. The worker builds it from the restored bodies and undo records.
- `ScriptHistory` content gets structural, digest and base checks only. Its correctness is part of the operator trust.
- The import writes the snapshot provenance mark: the manifest SHA-256 in the `UtxoMeta` row `00 50` of the index namespace. Only `reset_offline` (`rebuild-index`) removes it. A snapshot export with indexes stops while the mark exists (`RCV-17`).
- `TxLookup` and `ScriptHistory` attach as two sealed generations over the same heights. A rollback retires each generation that covers the disconnected block (`REO-04`). Thus a reorg that disconnects the anchor block removes the attached rows, and the worker builds the indexes again from genesis.
- Proof: Tagged `IDX-13` tests cover import, attachment, provenance, and rollback; imported `ScriptHistory` correctness remains operator-owned.

### Compact-filter data and serving

- `crates/index/src/segment/tail.rs` (`build_filter`, `append_filter`) and `crates/index/src/segment/bulk_builder.rs` (`build_block_filter`, `filter_header`) select BIP158 basic-filter scripts and compute BIP157 filter hashes and chained header commitments; `crates/index/src/index/filters.rs` defines only the `BasicFilter` record.
- `bitcoin::bip158::GcsFilterWriter` owns deduplication and encoding (P=19, M=784931), without a second block decode.
- Proof: pinned Core-vector and same-block-spend tests in `crates/index/src/segment.rs` (`core_filter_vectors_read_back_through_the_segment_snapshot`, `oversized_scripts_stay_in_basic_filters`, `same_block_spends_resolve_locally_and_empty_filters_encode_zero`).
- Inputs are distinct nonempty output scripts excluding OP_RETURN, plus nonempty spent-prevout scripts.
- Same-block spends resolve from the parsed block before consulting the existing authoritative undo record.
- Genesis outputs and oversized scripts follow BIP158, not UTXO admission rules.
- There is no second UTXO set or consensus-validation path.
- Under the current format-11 index layout, compact-filter rows live in `ColumnFamily::Filters` alongside `UtxoMeta` metadata:
  - In `ColumnFamily::Filters`, `generation_BE8 || height_BE4` stores `block_hash || filter_hash || filter_header || serialized_filter` (96-byte prefix; hashes in wire byte order).
  - In `IdxMeta`, `filter/stale/ || block_hash` stores that block's original filter row. Generation scans and range deletes operate on `Filters` only.
  - Watermark key `00 46` in `UtxoMeta` stores the usual height and hash.
- Rows, header-chain advancement, cursor, and watermark commit atomically through the existing writer fence.
- `attach_compact_filter_segment` refuses an existing watermark with `WatermarkMismatch`. Without a watermark, it returns `CompactFiltersPopulated` if it finds legacy `01 46` rows in `UtxoMeta` or any rows in `ColumnFamily::Filters`. It does not convert either layout in place. An unsupported format at startup follows `IDX-05`.
- Selective reset deletes the `Filters` family rows, its `IdxMeta` segment metadata, the legacy `01 46` prefix in `UtxoMeta`, and the watermark. It preserves hash-keyed retained rollback filters in `IdxMeta`; only a full reset reclaims that prefix.
- Rollback removes the disconnected block's row before reconnecting the active branch.
- A tail unwind MUST copy the disconnected filter and rewind the watermark in one commit. If the write fails, the active row and watermark remain unchanged.
- When a sealed generation retires, the writer reads exact keys after the fork through the old tip. If the fork is unknown, the writer starts at height zero. The writer MUST NOT scan the common prefix when the fork is known.
- The writer stages hash-keyed copies in batches. It flushes at 32 MiB before reading the next row. A batch can exceed the threshold by at most one bounded record. Each flush checks the revision, reset state, and watermarks. Only the final batch retires the source and rewinds the watermark. An interruption can leave duplicate copies of previously connected blocks. The source stays published. A retry writes the same hash keys.
- Each serialized filter MUST fit in 1,200,000 bytes. The BIP158 basic filter has at most one element per nine serialized block bytes. With P = 19 and M = 784931, the bit count is bounded by the element count times (20 + M / 2^19), plus the CompactSize prefix.
- Proof: `crates/index/src/index/tail_writes.rs` (`filter_only_tail_rollback_retains_disconnected_filters`, `sealed_retirement_retains_only_disconnected_heights`, `corrupt_sealed_filter_refuses_rollback_without_retiring`); `crates/index/tests.rs` (`filter_rows_and_cursor_publish_atomically_and_reset_preserves_txindex`).
- Activation after IBD backfills from genesis using existing bounded batches.
- The node MUST retain all required block bodies and undo records.
- Pruning and `blockfilterindex` are rejected together at configuration time.
- An already pruned prefix or missing undo makes only filters unavailable.
- A filter watermark is never anchored above missing history.
- The operator MUST restore complete history before enabling filters.
- `getblockfilter` serves basic filters for blocks on the applied active chain.
- `getblockfilter` also serves a basic filter for a disconnected block when rollback retained that filter. The answer carries the filter bytes and the chained header that the block had while active.
- Retention has no height cutoff and no time cutoff. Selective reset or rebuild can clear active `Filters` family rows, but hash-keyed stale rows remain until a full reset reclaims their prefix.
- A common-prefix block keeps no stale copy from a sealed retirement. The block receives a fresh active row when the index re-applies the active branch.
- Core also indexes disconnected filters by hash. The local rebuild and history limits above still apply.
- Blocks disconnected before this retention existed have no stale row. The query returns no filter for those blocks. No migration creates those rows. The RPC returns -5 for those blocks.
- A header alone cannot authorize a retained row. A block that never connected has no stale filter. The RPC returns -5 with the Core message `Filter not found. Block was not connected to active chain.`
- A committed disconnect that precedes index publication records the height, block hash, and parent hash. The chain observer MUST NOT perform index I/O. The worker processes these identities in height order after active coverage catches up. A known header or a stored body without a disconnect does not qualify.
- Replay requires the exact parent filter header, retained body, and matching undo. The worker MUST use its ordinary history, CPU, and build limits. A replay write checks the ordinary fence and MUST NOT change a watermark or the consumer cursor. The RPC waits for a pending identity under the same publication deadline.
- Pending identities are process-local. Their count is limited to the configured rollback cutover. Overflow drops a new hint and increments `index.filters.disconnects_dropped`. A restart before publication, unavailable history, or a rebuild can leave the filter absent. A committed copy survives restart. The node does not backfill older disconnects.
- The worker MUST recheck the applied tip after it selects a disconnect. A missing read MUST check pending membership after snapshot capture. If replay completed across that capture, the reader must retry with a new snapshot.
- Proof: `crates/index/src/runtime.rs` (`disconnect_before_publication_retains_only_committed_forks`, `missing_disconnected_history_never_substitutes_the_winning_branch`, `filter_status_reports_opening_but_preserves_terminal_failures`, `new_disconnect_is_not_consumed_against_an_older_covered_tip`, `disconnect_arriving_during_snapshot_capture_is_not_reported_absent`).
- The query MUST reject a truncated row, a block hash mismatch, or a filter digest mismatch. It MUST NOT report a corrupt row as absent.
- Range queries and P2P serving use only the captured active branch. Stale rows never enter a range answer.
- A disabled index returns RPC -1, a malformed hash returns -8, and an unknown block or filter type returns -5.
- For pending filter coverage only, the single-block RPC adapter waits up to one second for publication. It releases the old view, subscribes before the next read, and checks coverage again. A timeout returns RPC -1 with a retry reason. Shutdown and worker failure wake all waiters. Validation, status reads, and range queries MUST NOT wait for this adapter.
- Proof: `crates/index/src/runtime.rs` (`single_filter_waits_for_durable_publication_without_holding_the_old_view`, `pending_filter_wait_ends_on_shutdown_or_worker_failure`, `cancelling_a_filter_read_leaves_other_readers_and_the_worker_live`).
- The query engine captures immutable block identities and one index snapshot without acquiring chain-transition authority.
- Single-filter and range queries require the filter watermark to match the captured applied tip (`IDX-03`).
- If the watermark lags, the query returns `Retry` before it emits any filter.
- Proof: `crates/index/src/runtime.rs` (`compact_filters_require_tip_coverage_before_serving_any_prefix`).
- Single-filter queries keep the tip-coverage rule for stale rows. A lagging watermark returns `Retry` for active blocks and for retained disconnected blocks.
- Proof: `crates/index/src/runtime.rs` (`disconnected_filters_survive_restart_and_reorg_back`).
- P2P resolves filter stop hashes against the applied chain.
- A competing headers-only branch does not change which filters are servable.
- Proof: `crates/node/src/p2p/chain_query.rs` (`compact_filters_follow_applied_chain_when_competing_headers_lead`).
- P2P streams at most one filter payload at a time under the send-headroom gate.
- Header and checkpoint replies retain only commitments.
- Requests are bounded to 1,000 filters, 2,000 hashes, or 100,000 checkpoint headers (below the 4 MB envelope).
- When the tip changes during streaming, already-sent filters still belong to the captured stop chain.
- A completed range is not replayed.
- If only the outbound send-headroom gate stops a pass after a prefix was sent, the pass parks the remainder.
- The remainder starts after the last sent filter and keeps the stop height the prefix was computed against.
- The stream resumes without repeating a filter.
- Any other interrupted prefix closes the connection instead of silently abandoning the tail.
- A resumed range whose stop height has moved also closes the connection.
- Disabled, unavailable, unknown, non-basic, and oversized requests receive no filter answer.
- For decoded non-basic types, unknown or unapplied stops, inverted ranges, and oversized ranges, bitcoin-rs keeps the connection open without discouragement.
- Core 31.1 disconnects those requests.
- Proof: `crates/node/src/p2p/chain_query.rs` (`invalid_compact_filter_requests_are_ignored_without_querying_the_index`) and wire checks in `tools/compact-filter-interop/run.py`.
- To bridge a just-announced tip and asynchronous publication, a valid P2P request can be deferred for up to five seconds.
- Time refused by the aggregate outbound budget is not counted toward the five seconds.
- Time taken by the index or the connection queue is counted toward the five seconds.
- Socket poll retries one pending request per connection, so inbound traffic, ping, and cancellation remain responsive.
- A second pending filter request or an expired deadline closes the connection.
- No response is replayed after streaming a payload.
- Chain validation never waits, and filters are never generated synchronously.
- Pinned Core vectors, durable reset/reopen tests, and the Core/Kyoto runner are described in [`tools/compact-filter-interop/README.md`](../../tools/compact-filter-interop/README.md).

## Full-stack crash and portable bundle verification scope

- **Full-stack crash convergence**: the recovery model across chainstate, checkpoints, block bodies, and derived indexes is normative in [recovery.md](recovery.md) (`RCV-01` to `RCV-04`).
- The process termination test under `IDX-05` does not simulate power loss.
- **Portable bundle cross-process scope**: `crates/index/tests.rs` proves export/restore equality, damage refusal, existing-destination preservation, cancellation, missing-body withhold, restore-below-tip reconciliation, and reset over real RocksDB stores (`IDX-11`).
- Historical private runs covered same-chain restore, off-chain refusal, a live reorg after restore, wrong-full-txid rejection despite a matching prefix, and foreign-format refusal. The case receipt is `.outline/evidence/snapshot-stage2-live/runs/20261026T200208Z-remaining-1850397/` (binary SHA-256 `9406226483c7ac4c29f822e133a1f36bea82cc2c1078b8f16388a4e5df2`). The separate format-refusal receipt is `.outline/evidence/snapshot-stage2-live/runs/20261026T190659Z-remaining-1337602/`. The height-150,000 cost characterization is `.outline/evidence/snapshot-stage2-live/runs/20261026T192106Z-c150-cost/`. These records do not measure the current implementation.
- Limits: this evidence does not include a live export invalidation race, a power-loss campaign, or proof of bodies absent from the receiver. Private receipts do not substitute for a portable process test or a current performance result.

## Verification boundaries

Index codec, bundle import/export, runtime failure-injection, and public query tests own format, fence, partial-publication, restart, and unavailable-query behavior. Portable/derived indexes remain rebuildable evidence, and the live gaps above are not closed by fixture coverage.
