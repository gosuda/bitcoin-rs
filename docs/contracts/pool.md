# Native pool contract
The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHOULD**, **SHOULD NOT**, and **MAY** express requirement levels as defined in [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119.txt). Operator use: [Native pool operation](../pool.md).
## Owners

| Boundary | Authoritative owner | Evidence boundary |
| --- | --- | --- |
| Operator configuration | `crates/node/src/options.rs`, `crates/node/src/config.rs` | Owner-local configuration refusal tests. |
| Composition and shutdown | `crates/node/src/lifecycle.rs`, `crates/node/src/pool.rs::composed_core_config` | Lifecycle and pool composition tests; no deployment certification. |
| Jobs and SV1 | `crates/wire/src/mining/pool/job.rs`, `crates/wire/src/mining/pool/core.rs`, `crates/wire/src/mining/pool/stratum/sv1.rs` | In-tree job and SV1 protocol tests. |
| Solo SV1 | `crates/node/src/pool.rs`, `crates/wire/src/mining/pool/job.rs`, `crates/wire/src/mining/pool/core.rs` | Candidate checks and regtest cases in `bin/bitcoin-rs/tests/pool_solo.rs`. |
| SV1 share difficulty | `crates/wire/src/mining/pool/stratum/sv1/vardiff.rs`, `crates/node/src/pool.rs` | Session rate, decimal bounds, and in-flight target cases. |
| SV2 protocol | `crates/wire/src/mining/pool/stratum/sv2.rs` | `crates/wire/tests.rs` (`mod mining_pool_sv2`, `pool-sv2`); no external miner interoperability claim. |
| Node SV2 adapter | `crates/node/src/pool/sv2.rs`, `crates/node/src/pool/authority.rs` | Adapter and authority-file refusal tests. |
| Accounting | `crates/wire/src/mining/pool/ledger.rs`, `crates/node/src/pool/ledger/store.rs`, `crates/node/src/pool/ledger/kv.rs` | Shared ledger cases and the independent backend crash-worker target. |
| Applied-chain observations | `crates/node/src/pool/ledger.rs` | Local observation/reconciliation evidence, qualified by available indexes. |
| Management API | `crates/wire/src/handlers/pool.rs` | Handler and authenticated HTTP tests. |

Source owners in the table use repository-relative paths.

## Clauses

Both modes use the same mining control. Requirements for the ledger, durable accounting, reconciliation, payouts, and SV2 apply only to PPLNS.

### `POOL-01`: Explicit enablement and operator configuration
- The pool is off by default.
- The `pool` feature MUST NOT enable the runtime implicitly.
- To enable Stratum, the operator MUST select either `--pool` for PPLNS or `--pool-solo ADDRESS` for solo SV1.
- Both modes MUST require an explicit listener and an exact plain-decimal share difficulty.
- Solo mode MUST require `--pool-v1-bind` and an address valid for the selected network.
- With `--pool-solo`, the node MUST reject any explicit `--pool` value, the SV2 bind, the authority key, and the pool data directory.
- It MUST also reject explicit PPLNS work window, reward script, fee, maturity, confirmation, reorg watch, and payout limit settings.
- These exclusions MUST apply across configuration sources, even for explicit default values.
- PPLNS MUST require a nonempty pool data directory, a positive work window, and a reward script.
- SV2 MUST require PPLNS and the `pool-sv2` feature.
- If the operator sets `--mining-payout-address`, its scriptPubKey MUST match the selected mode's reward script.
- The ledger MUST NOT infer ownership or redirect a coinbase.
- Ports MUST be nonzero.
- SV1 and SV2 addresses MUST differ.
- Non-loopback binds MUST require `pool_allow_non_loopback`.
- Omission of `pool_allow_non_loopback` MUST NOT imply permission.
- The SV2 bind and authority-file path MUST be paired.
- Sub-options MUST NOT be silently ignored when disabled.
- The node MUST reject maturity below 100, zero payout confirmations, and fees above 10,000 basis points.
- The node MUST reject a reorg watch shorter than maturity, payout-confirmation depth, or the fixed 6-confirmation abandon depth.
- Reward scripts MUST be nonempty, at most 10,000 bytes, minimally encoded, and not `OP_RETURN`.
- Passing these checks MUST NOT be represented as proof of spendability or control.

#### Solo rewards and restart

- The node MUST derive the reward script from the solo address. The address check does not prove control of that script.
- Each job MUST pay the full subsidy and transaction fees to that script. The node MUST reject a different destination or a split reward.
- A zero-value witness commitment MAY accompany the reward.
- Solo logins MUST have one nonempty label and MAY have one nonempty worker suffix after a dot.
- Each part MUST contain only ASCII letters, digits, underscores, or hyphens.
- The node MUST NOT require account registration or use the password for solo admission. A login MUST NOT change the destination.
- The node MUST validate shares. It MUST submit found blocks through mining control. Solo success MUST NOT imply a ledger credit.
- Solo mode MUST NOT open a pool directory or ledger, allocate a ledger epoch, or publish an accounting operator handle.
- It MUST NOT record shares, rounds, balances, or payouts in durable pool storage. Pool accounting RPCs MUST remain disabled.
- The node MUST NOT restore solo sessions, jobs, or duplicate history on restart. Normal node chain storage still applies.

### `POOL-02`: Schema consent, storage, and immutable policy
- The additive `PoolLedger` family has explicit approval.
- This approval does not authorize deployment or existing-data cutover.
- Verification MUST use disposable stores, including old-schema fixtures.
- Verification MUST NOT open or migrate operator databases.
- The pool MUST use the selected backend through the storage-owned `KvStore` boundary.
- The pool MUST NOT take a direct engine dependency or implicitly reset a database.
- The service MUST lock the dedicated pool directory.
- The service MUST create a ledger only when absent.
- The service MUST reopen only with the persisted immutable policy equal.
- Policy changes MUST NOT reinterpret history.
- A policy mismatch MUST fail rather than delete or recreate the database.
- Creation or opening plus run-epoch allocation MUST precede admission.
- The epoch MUST separate restarted protocol job identities.
### `POOL-03`: Shared admission and bounded deferred work
- SV1 and SV2 MUST share one total and per-IP limiter with defaults 128 total and 8 per IP.
- Both limits MUST be positive and per-IP MUST NOT exceed total.
- Retention MUST use limits owned by `crates/node/src/pool.rs`: `MAX_RETAINED_JOBS`, `SESSION_SLOTS_PER_CONNECTION`, and `MAX_SHARES_PER_JOB`.
- Owner sessions and TCP connections are distinct budgets.
- The deferred share-ledger outbox MUST use `MAX_OUTBOX_RECORDS` and `MAX_OUTBOX_BYTES`.
- Outbox exhaustion MUST reject work pre-validation.
- In PPLNS mode, SV1 MUST withhold success until accounting completion.
- When a Stratum V2 connection ends, the host MUST release every owned session to keep the bounded session table available.
- Found-block processing MUST reserve capacity before feed or validation emits record-requiring work.
- The capacity reservation provides 8 slots shared by reservations and recovery records, with 4,000,000 bytes per slot.
- Failed writes MUST keep the compact projection, not full blocks.
- Per-connection limits stay in force.
- An SV1 worker that submits a found block can run script validation. Each worker MUST have a stack of at least 2 MiB. The default is 2 MiB.
- Proof: `crates/wire/tests.rs` (`connection_stack_default_and_minimum_are_two_mib`) checks the 2 MiB default and minimum. `crates/node/src/mining.rs` (`submit_block_on_half_the_sv1_default_stack_connects_a_consensus_limit_tapscript_block`) connects a block with a maximum-depth tapscript spend through `MiningCoordinator::submit_block` on a thread with half the default stack. That test does not run an SV1 session. It does not measure the stack that the session frames use.
- The SV2 listener MUST distribute sockets across two shared workers. These workers use the default thread stack size.
- Each SV2 worker MUST queue at most 32 incoming sockets. Queued sockets MUST retain their admission permits.
- If both queues are full, the listener MUST drop the new socket.
- Each SV2 worker MUST process at most 64 ready sockets per batch. It MUST check for cancellation before each turn.
- The node MUST limit each SV2 frame payload to 8 KiB and each transport's encrypted output queue to 1 MiB.
- No single bound claims a total-process memory bound.
### `POOL-04`: Authority-key handling
- The SV2 authority MUST be a matching BIP340 x-only public and secret pair.
- The authority authenticates transport and MUST NOT be treated as payout custody.
- On Unix, the file MUST be a regular file with bits exactly `0600`.
- On Unix, the loader MUST open the file with `RDONLY|CLOEXEC|NOFOLLOW|NONBLOCK` and check metadata on the opened descriptor.
- On Windows, the loader MUST check the opened handle before reading. The node process user MUST own the regular disk file.
- The Windows DACL MUST be protected. It MUST contain exactly one explicit allow entry for that user with exactly `FILE_GENERIC_READ | FILE_GENERIC_WRITE`.
- A final-component symlink, Windows reparse point, or special file MUST NOT bypass the check.
- Content MUST be exactly two ASCII-whitespace-separated 64-hex-digit fields, with public first and secret second.
- Input over 256 bytes or extra fields MUST be rejected.
- On other platforms, the loader MUST fail closed with an unsupported operation error.
- File, decoded-secret, and stored-secret buffers MUST use zeroizing ownership.
- `Debug` MUST redact the secret.
- Parse errors MUST NOT include key input.
- This rule does not certify dependency, kernel, or transient copies.
- Operators SHOULD protect ancestor directories.
- `NOFOLLOW` MUST NOT be described as an ancestor-directory guarantee.
### `POOL-05`: One mining owner and acknowledgement boundaries
- Both protocols MUST derive jobs and validate work through the shared `MiningControl`-backed owner.
- Both protocols MUST NOT add a second template or consensus validator.
- Found blocks MUST submit through node mining control before the accounting record finalizes.
- The outcome MUST NOT substitute for active-chain evidence.
- After `Applied`, the active job MUST retire synchronously.
- The owner MUST NOT delay retirement until the pending-share count reaches zero.
- The node MUST run `invalidate_active` before ledger, outbox, or acknowledgement processing.
- Work on a retired job is stale.
- A byte-identical replay keeps duplicate identity (SV1 21 vs 22; SV2 `stale-share` vs `duplicate-share`).
- A duplicate or stale share MUST NOT receive a second credit.
- For both modes, the node MUST use the configured share difficulty as the initial SV1 difficulty and minimum per session.
- The SV1 maximum MUST equal 1,024 times the minimum, rounded down to fit 19 decimal digits and capped at `9999999999999999999`.
- Automatic changes MUST occur only on new jobs, at least 60 seconds apart. The rate MUST use accepted shares and elapsed time for that session.
- For SV1, difficulty doubles above eight accepted shares per minute. It halves below four. The result MUST stay within the limits.
- SV1 MUST reject out-of-range `mining.suggest_difficulty` values. A valid suggestion MAY change the next job, not work already issued.
- When difficulty changes, SV1 MUST send `mining.set_difficulty` before the `mining.notify` that uses the new value.
- Each SV1 job MUST retain its issued target. During the grace period, in-flight work at the previous difficulty MUST use the easier target. The default grace period is 10 seconds.
- Miners MUST discard all earlier work when a job sets the clean-jobs flag.
- An exact `inconclusive-not-best-prevblk` receipt on an in-flight sibling MUST give a nonfatal stale response. PPLNS MUST complete the durable record first.
- Any other rejection MUST NOT be answered stale.
- SV2 `SubmitShares.Success` MUST wait for host confirmation of the durable outcome.
- An idempotent record MAY satisfy this confirmation.
- Queued or failed work MUST NOT present as committed.
- PPLNS SV1 success MUST wait for a completion token covering the share write, plus block-record write for found blocks.
- Failed inline writes MAY sit in the bounded outbox, but queueing MUST NOT complete the response.
- Each SV1 session MUST keep at most one pending accounting response.
- Sessions MUST shed extra work pre-validation as retryable and poll only after completion.
- Work lost before completion MUST NOT have received success.
- Found records MUST start pending and deduplicate by block and share identity.
- Retries MUST NOT double-allocate.
- Parents, clean-job flags, and receipts MUST NOT serve as reorg/maturity evidence.
### `POOL-06`: PPLNS reward and maturity
- Rounds MUST snapshot the work-weighted accepted-share window at the solving share, not connection, account, or share counts.
- Fixing MUST require authoritative canonical observation of the exact block and coinbase with agreeing txid and value.
- Missing bodies or contradictions MUST NOT fabricate a reward.
- Gross reward MUST equal observed coinbase outputs paying the pool script.
- The fee MUST be floor-rounded integer basis points, and allocations MUST conserve net reward.
- Balances MUST credit only after configured maturity with confirmations `tip_height - block_height + 1`.
- The maturity threshold MUST be at or above 100.
- Admission MUST require a registered payout script.
- Decimal account IDs MAY carry one nonempty worker suffix.
- Login syntax MUST NOT be represented as ownership proof.
### `POOL-07`: Hash-keyed reorg reconciliation and conservation
- Membership MUST be observed by exact block hash, with height used as a lookup hint only.
- Known displaced hashes MUST stay distinguishable from unknown hashes, even when the replacement tip is lower or equal.
- The adapter MUST take stable applied-chain observations.
- The adapter MUST check transaction and spend index hints against the canonical body before accepting payout evidence.
- A displaced matured round MUST orphan and reverse allocations.
- Reversal MUST consume available funds first, with the remainder recorded as an explicit deficit.
- Reversal MUST NOT erase a reservation or rewrite paid amounts.
- Future credits MUST clear deficits before increasing available funds.
- Accounting MUST keep `available + reserved + paid - deficit` equal to credited matured allocations.
- Unknown membership MUST NOT prove canonicality or displacement.
- Monitoring is bounded by the watch horizon and MUST NOT be advertised as unlimited deep-reorg recovery.
- Payout reversal MUST preserve reservation and accounting transitions.
- Mempool absence MUST NOT prove unusable signatures or unspendable inputs.
### `POOL-08`: External signing without wallet custody
- Pool RPC MUST stay authenticated and key-free.
- The pool MUST NOT generate, import, expose, or use payout private keys.
- The external signer owns funding, input selection, signatures, and fees.
- `preparepayoutbatch` MUST reserve with a 32-byte idempotency key.
- It MUST NOT lower the minimum payout (floor 546 satoshis through `MAX_MONEY`) or exceed the output cap (absolute maximum 2500).
- Requests MUST use strict canonical BRPR v1 and receipts BRPT v1 with big-endian integers.
- BRPR specifies exact outputs plus authorized change scripts.
- BRPT specifies batch ID, txid, and raw transaction.
- Receipts MUST recompute the txid and match the exact payout-output multiset.
- Receipts MUST reject unauthorized extras and invalid or duplicate inputs.
- Receipts MUST preserve reservations on rejection.
- Replacements MUST conflict with earlier signed transactions rather than double-pay.
- At most one authorized change output is allowed, and node policy supplies none.
- Node-composed batches MUST reject all extra change.
- Receipt checks MUST NOT be described as signature or ownership verification.
- `recordpayoutreceipt` MUST NOT broadcast transactions.
- Chain observation of the txid provides acceptance evidence, and payment confirmation requires the configured depth.
- Failures, timeouts, and rejections MUST NOT implicitly release reservations.
- Cancellation MUST require a prepared batch plus an explicit `never_handed_to_signer`/`signer_revoked` basis established by the operator.
- Missing txindex or script-index observer errors MUST NOT become nonpayment or safe-abandonment evidence.
### `POOL-09`: Lifecycle and protocol scope
- In PPLNS mode, composition MUST build the ledger and operator handle before RPC publication.
- Listeners MUST start only after RPC bind plus an initial template.
- Reconciliation MUST NOT hold shutdown hostage to a future generation.
- Shutdown MUST stop admission, cancel and join workers, and drain bounded deferred work within the deadline.
- A deadline miss or panic MUST be reported as an error, not success.
- SV2 is limited to the `sv2.rs` role matrix.
- This matrix covers Noise responder, setup v2, standard and extended channels, per-connection group, job and share handling, plus reconnect.
- Custom jobs or work selection, Job Declaration, Template Distribution server, extranonce-prefix changes, and extensions negotiation MUST NOT be advertised.
- The in-process template source MUST NOT be confused with a Template Distribution server.
- Proof: `lifecycle::tests::pool_cancels_before_producer_joins_and_drains_within_shared_deadline`, `lifecycle::tests::pool_drain_ends_at_the_shared_teardown_deadline`, and `lifecycle::tests::producer_timeout_abandons_a_blocked_pool_worker` check teardown ordering, shared deadlines, and worker abandonment. `pool::tests::generation_publications_wake_the_pool_worker_without_a_timer`, `pool::tests::shutdown_detaches_a_blocked_reconcile_worker`, and `pool::tests::abandoned_worker_keeps_later_shutdown_out_of_the_ledger` check worker wakeups and detached shutdown. `pool::tests::shutdown_returns_cleanly_when_both_queues_drain` and `pool::tests::shutdown_preserves_the_first_ledger_failure_with_both_pending_counts` check bounded drain completion and preserved ledger failure reporting with pending queue counts. `mining::pool::core::tests::outbox_drain_stops_before_the_next_item_once_interrupted` and `mining::pool::core::tests::outbox_drain_stops_before_the_next_retry_once_interrupted` check bounded outbox drain interruption. `mining::pool::stratum::sv1::session::tests::a_panicking_refusal_preserves_admitted_sessions_and_is_reported`, `mining::pool::stratum::sv1::session::tests::a_pending_resolution_cannot_extend_the_handshake_or_hold_its_permit`, `mining::pool::stratum::sv1::session::tests::ordinary_shutdown_closes_sessions_without_waiting_for_a_stalled_resolver`, and `mining_pool_sv1::frames_of_an_unnegotiated_extension_are_discarded` check session admission, shutdown, and protocol scope.
### `POOL-10`: Consensus quarantine containment
- A template refresh that `MiningControl` refuses with `MiningControlError::Quarantined` MUST retire every active job at once and mark the pool quarantined (`API-39`).
- While the mark is set, each SV1 session MUST close at its next poll. Each SV2 connection MUST send a group-addressed `CloseChannel` with the reason code `consensus-quarantine` when it has channels, and then close at its next loop turn. A new session closes when it becomes ready.
- SV1 has no message that tells a miner to stop without new work. A clean-jobs signal needs a new job, and the node must not issue one. Thus for SV1 the close is the signal. For SV2, `CloseChannel` is the stop signal and the close follows it. A miner then fails over or reconnects. Work on a retired job stays stale (`POOL-05`).
- Blocks found through the pool MUST go through `MiningControl::submit_pool_block`. `MiningCoordinator` refuses a call that starts while the quarantine is set, also for a job issued before the set. It holds the clear guard (`ARCH-09`) while it applies the block, so a set waits for a block that is in progress. `Quarantined` is not `Unavailable` or `Failed`, so the pool does not retry the block.
- The next installed template removes the mark.
- A reconcile page that starts while the quarantine is set MUST NOT apply a chain observation to the ledger. The ledger host still drains the found blocks that wait in its queue. Thus no round matures or gets a credit, no round is orphaned, and no credit is reversed. No payout batch is confirmed, reverted, or failed. The pause discards nothing, and the first reconcile after a clear applies the observations that waited (`API-39`). Each page of rounds and payout batches holds the clear guard (`ARCH-09`) from its first read to its commit. The rounds part and the payout part of a page each check the quarantine again after they take the ledger write lock. A part that finds the quarantine set applies nothing. A part past its check commits, and a set waits for it. The pass stops before the next page.
- While the quarantine is set, the payout flow is closed. A call to `preparepayoutbatch`, `getpayoutrequest`, `recordpayoutreceipt`, or `cancelpayoutbatch` that starts while the quarantine is set MUST answer `-32603` and change nothing. Thus no new payout reserves a balance, and no new payout request reaches a signer through the node. A batch that was prepared before the set and that the signer already has can still be paid outside the node. If the first reconcile after the clear reverses a credit that such a batch spent, the ledger books the shortfall as `deficit_sat`. The reconcile pause keeps a credit in place that the first reconcile after the clear can reverse. The refusal ends the chance that a payout spends such a credit meanwhile. Each of these calls holds the clear guard until its ledger write ends, so a set waits for a call that is in progress. A refused call changes nothing, so the operator can send it again after the clear. `getpayoutbatch`, `getpoolbalances`, `getpoolrounds`, `getpoolinfo`, and `registerpoolaccount` stay available, because they start no payout.
- When a quarantine is set at startup, the listeners MUST start without a job. This is the one exception to the initial-template rule of `POOL-09`, so a restart does not fail because of a quarantine.
- Proof: `mining_pool_sv1::a_consensus_quarantine_refusal_retires_the_job_and_closes_sv1_sessions` checks job retirement and the SV1 close. `mining::tests::consensus_quarantine_refuses_local_production_but_applies_an_operator_block` checks the pool block refusal. `pool::sv2::tests::a_consensus_quarantine_closes_the_channel_group_and_ends_the_connection` checks the SV2 `CloseChannel` and the instruction to end the connection. `pool::tests::pool_start_under_consensus_quarantine_binds_listeners_without_a_job` checks the startup exception. `pool::tests::reconciliation_credits_no_round_while_a_consensus_quarantine_is_set` checks that a matured round gets no credit while the quarantine is set and gets it after the clear. `quarantine::tests::a_set_returns_only_after_every_clear_guard_is_dropped` checks that a set waits for a held guard. `handlers::pool::tests::the_payout_flow_is_refused_while_a_consensus_quarantine_is_set` checks that the four payout RPCs answer `-32603` and change nothing. It also checks that the read RPCs stay available and that the refused receipt succeeds after the clear. `mining::tests::a_set_waits_for_a_pool_block_submission_in_progress` parks a pool block inside its commit. It checks that a set answers only after the block commits. `handlers::pool::tests::a_set_waits_for_a_payout_batch_preparation_in_progress`, `handlers::pool::tests::a_set_waits_for_a_payout_request_export_in_progress`, `handlers::pool::tests::a_set_waits_for_a_payout_receipt_in_progress`, and `handlers::pool::tests::a_set_waits_for_a_payout_cancellation_in_progress` park each payout call in its ledger write. They check the same wait. `pool::tests::a_set_waits_for_the_reconcile_page_in_progress` parks a reconcile page at its ledger commit. It checks that the set answers only after the round matures. `pool::tests::a_set_that_lands_before_a_pages_abort_check_stops_the_page` parks a reconcile page at its first ledger read, after the page takes its guard. It starts a set, and it checks that the round stays pending and that no credit is booked.
- Proof: `pool::tests::a_set_before_the_payout_abort_check_leaves_the_batch_unchanged` checks that quarantine preserves the batch revision, reservation and balance. After the clear, the first pass confirms the payout. Repeating the pass does not pay it again.
## Evidence boundary

Current execution results belong to CI or the PR. In-tree protocol and ledger evidence does not certify an external miner or the entire tree. Existing operator databases MUST remain untouched. Deployment and existing-data cutover require separate approval.
