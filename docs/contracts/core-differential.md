# Bitcoin Core differential contract

libbitcoinkernel oracle tests prove consensus-script parity. This page owns live Bitcoin Core node comparisons: observable chain identity after a real P2P sync and curated acceptance through public RPCs. The reference is a running pinned binary, not a replay of captured JSON.

## Clauses

### `CORE-01`: Pinned Core 31.1 bitcoind

- **Owner**: `scripts/install-bitcoind.sh` (`install-bitcoind.ps1` on Windows).
- The live lane downloads the Bitcoin Core 31.1 artifact for the host platform (`x86_64-linux-gnu`, `aarch64-linux-gnu`, `arm64-apple-darwin`, or `win64`) from bitcoincore.org.
- The lane checks the archive SHA-256 pinned for that platform in `core-compat.toml` before extracting `bitcoind` (`bitcoind.exe` on Windows).
- The bash script serves POSIX shells; `install-bitcoind.ps1` serves native PowerShell.
- The harness reuses a cached prefix only when its stamp matches that SHA-256 hash.
- The check MUST also verify that `bitcoind -version` completes successfully and reports `v31.1`.
- Proof: no indexed in-tree proof covers the actual platform downloads yet; the evidence index records this clause as a gap. `scripts/tests/test_install_bitcoind.py` covers cache reuse/replacement and the version probe for the bash installer, and `scripts/tests/test_install_bitcoind_ps1.py` covers the native PowerShell lane on Windows, but both are outside the Rust/Lean/TLA contract indexer.

### `CORE-02`: Observable chain identity matches after P2P sync

- **Owner**: `scripts/run-p2p-core-interop.sh`.
- After bitcoin-rs catches up to Core on regtest, `getblockcount`, `getbestblockhash`, and `getblockchaininfo.{chain,blocks}` agree.
- Evidence schema `bitcoin-rs-core-differential-v4` is verified by `crates/p2p/tests.rs`.
- This test complements `kernel_block_parity` / `kernel_vector_parity`.
- Those tests check the C++ engine in-process.
- This test checks a running Core node.

### `CORE-03`: BIP152 compact-block relay against live Core

- **Owner**: `scripts/run-p2p-core-interop.sh` phases A–C plus the raw BIP152 probe; verified by `assert_bip152_relay` in `crates/p2p/tests.rs`.
- Phase A mines coinbase-only blocks through `generateblock` templates.
- Every near-tip compact fetch reconstructs fully with no `getblocktxn`.
- Phases B and C mine blocks over seeded mempool transactions (seeded before bitcoin-rs connects, so the node never learns them).
- A three-tx block recovers via `getblocktxn`/`blocktxn`.
- A 130-tx block exceeds the bounded missing list and falls back to one full-block `getdata`.
- Near-tip latency and bandwidth are recorded per phase and separated from the IBD round in the evidence `performance` section.
- A raw scripted peer proves the serving side.
- The node answers `getdata(MSG_CMPCT_BLOCK)` with a `cmpctblock` whose header hashes to the tip.
- A valid `getblocktxn` returns a `blocktxn`, and out-of-range indexes end the connection.

### `CORE-05`: Proactive block announcements across a live reorg

- **Owner**: `scripts/p2p_block_announcement_probe.py`, invoked by `scripts/run-p2p-core-interop.sh`; verified by `assert_block_announcements` in `crates/p2p/tests.rs`.
- Equivalent scripted peers connect to pinned Core 31.1 and bitcoin-rs.
- One peer requests no announcement extension.
- One peer negotiates BIP130 `sendheaders`.
- One peer negotiates BIP152 v2 high-bandwidth relay.
- Each peer demonstrates the same current parent header before Core mines the block.
- The probe requires both nodes to emit, respectively, `inv`, `headers`, and unsolicited `cmpctblock` frames naming the newly accepted tip.
- Core then invalidates that block and mines a two-block competing branch.
- Both nodes MUST announce the replacement tip using the same negotiated mechanisms.
- Neither node MAY re-announce the abandoned hash after the reorg begins.
- The probe keeps each peer open for a bounded observation window after the replacement tip arrives.
- A later stale announcement still fails the run.
- This is a main-only qualification lane.
- Its presence and PR-CI compilation do not by themselves constitute recorded external evidence.
- The ecosystem matrix MAY upgrade CORE-05 only after the main workflow retains a successful evidence artifact for the merged implementation.

### `CORE-06`: BIP324 v2 transport against live Core

- **Owner**: `scripts/run-p2p-core-interop.sh`, with Core started as `-v2transport=1`; verified by `assert_transports` in `crates/p2p/tests.rs`.
- The main bitcoin-rs node keeps `--v2transport=false`, so CORE-02, CORE-03 and its connection to Core stay v1 evidence.
- Its leg MUST report `v1` with empty session ids on both ends.
- A fresh bitcoin-rs node with `--v2transport=true` dials Core.
- Core dials (`addnode … onetry true`) another fresh node with `--v2transport=true` and no other peer.
- Each node syncs the whole chain of Core over that v2 connection.
- For each connection the evidence records both ends' `getpeerinfo` `transport_protocol_type`, `session_id` and direction.
- Both v2 legs MUST report `v2` on both ends with the same 32-byte session id.
- Each leg MUST answer a `ping` Core sends after the sync with a `pong`.
- A third fresh node with `--v2transport=false` dials Core and syncs the same chain.
- The evidence `ibd_cost` records Core's `bytessent` and `bytesrecv` for it and for the v2 dialer as each reaches Core's tip.
- This measurement records the bandwidth cost of v2 rather than bounding it.
- The best block hash of the v2-off node is recorded with it and MUST equal Core's.
- Like CORE-05, this is a main-only qualification lane: the recorded evidence artifact, not the lane's presence, is what qualifies BIP324 interop.

### `CORE-04`: Curated live block and transaction acceptance

- **Owner**: `e2e/tests/acceptance.rs`, using `e2e::differential` and `ProcessNode`; no production validation hooks or second process harness.
- Both isolated regtest nodes receive the same 500 Core-mined funding blocks before comparison.
- Setup evidence records Core deployment and candidate template observations.
- Every candidate starts at a checked common height and tip with empty mempools and no peer connections.
- Blocks MUST extend that tip.
- The same serialized input is sent to both `submitblock` or both `testmempoolaccept` calls.
- Accept/reject disagreements fail the test.
- Reject-reason strings are retained without asserting their equality.
- Each case also requires the reference's expected accept/reject result.
- Block cases cover a Core coinbase-only block, bad merkle root, and multiple coinbase transactions.
- Block cases also cover short coinbase scriptSig, excessive coinbase value, and incorrect BIP34 height.
- Block cases also cover timestamp equal to MTP, and a max-version (0xFFFFFFFF) BIP68 spend with an unmet relative lock.
- Block cases also cover a spend that fails `OP_CHECKLOCKTIMEVERIFY`.
- A final Core-produced block spends the mature funding coin after all rejections.
- Transaction previews cover a valid mature spend, immature coinbase, and duplicate inputs.
- Transaction previews also cover overspend, output above the money range, and missing input.
- Transaction previews also cover an unsatisfied BIP68 relative height lock.
- Signatures are regenerated after input/output changes so they do not introduce an unrelated fault.
- `bad-prevblk`, `prev-blk-not-found`, `duplicate*`, `inconclusive*`, malformed replies, RPC/transport errors, and unexpected state changes are harness failures.
- They never count as matched consensus rejections.
- Previews and rejected blocks leave the common public state unchanged.
- Accepted blocks advance both nodes to the candidate hash.
- Each `acceptance-*.json` under the candidate's process evidence directory records input bytes and identity.
- It also records expected verdict, replies and checked states when observed, classification, and links to both process evidence directories.
- The initial input record is written before submission and retained even when a later check fails.
- Existing process evidence contains pinned binary identities, launch arguments, RPC transcripts, and output logs.
- This is a bounded curated suite. Coverage-guided live Core fuzzing and broader rule-family coverage remain follow-up work under #1323.

### `CORE-07`: Core functional suite lane

- **Owner**: `tools/core-functional/` with `fetch-core-tests.sh`, `run.sh` +
  `tools/core-functional/bin/runner.py`, `bin/bitcoind-wrapper`, `shim/sitecustomize.py`;
  `tools/core-functional/README.md` owns the measured-results record.
- `fetch-core-tests.sh` extracts the v31.1 functional suite only from a tag
  that resolves in a local Core checkout and stamps `PROVENANCE` (tag,
  commit, UTC date, source repo, paths) into the extraction directory; the
  runner copies tag and commit into every report.
- Adapter, not modification: no Core code is vendored or modified. The
  framework spawns `bin/bitcoind-wrapper`, which translates Core-style
  argv/conf into bitcoin-rs flags and drops unmappable tokens with a per-drop
  log; the node is invoked only through its public binary.
- Every `shim/sitecustomize.py` patch is disclosed with the node gap it
  bridges, carries an env var that disables it so the raw failure reproduces,
  preserves upstream post-conditions where it applies, and is deleted once
  the node-side gap closes.
- Measured reports are scoped to exactly the selected candidate list
  (`tests/clean-candidates.txt`): failures are triaged to numbered node gaps
  or harness causes, and no compatibility claim is extrapolated to scripts
  that were not selected.
- `tests/wrapper_smoke.py` verifies the wrapper's translation table,
  cookie/datadir layout, drop logging, and error paths without a Core
  checkout.
- Host prerequisite: a local Core checkout and a built node binary; CI does
  not run this lane.

### `CORE-08`: Out-of-process divergence classification

- **Owner**: `Monitor::poll` in `tools/divergence-monitor/src/monitor.rs`. The monitor is the only owner of the divergence status. It is a separate process. The node does not need it, and block validity does not depend on it. A reference node is a diagnostic witness. It is not a consensus authority.
- The monitor reads each node through JSON-RPC: `getblockchaininfo`, `getnetworkinfo`, `getchaintips`, `getblockhash`, and `getblockheader`. It also reads `getconsensusquarantine` on the local node. The only write is `setconsensusquarantine` (`CORE-09`).
- Each poll gives each reference one status: `clear`, `inconclusive`, `suspected`, or `confirmed`.
- The status is `inconclusive` when a node does not answer, when a reply is malformed, or when the reference serves another network. A block hash that is not 64 lowercase hexadecimal digits makes a reply malformed. A chainwork that is not 1 to 64 lowercase hexadecimal digits also makes a reply malformed. Another network has a different `chain` or a different block hash at height 0. An operational failure is never a consensus verdict.
- A reference in initial block download is `inconclusive`. It can accept a block without full validation, so the monitor makes no finding from it.
- A reference tip that is `--confirm-depth` blocks or more below the local tip is not at the tip. Such a reference is `inconclusive` when it has no finding. A finding keeps its own status.
- A different tip hash MUST NOT cause a finding. A different height in one poll MUST NOT cause a finding. A competing block above the confirmation depth MUST NOT cause a finding.
- A verdict conflict is one of these two conditions:
  - (a) The reference has a block in its active chain, and the local node rejects the block. The monitor examines each `consensus-invalid` and `operator-invalidated` entry of the local rejection record (`API-39`), and each local `invalid` tip. Each rejection entry that the monitor examines MUST have a string category. A missing category or a category of a different type makes the local reply malformed. The monitor skips other string categories.
  - (b) The local active chain contains an `invalid` tip of the reference. Core does not tell which block of the branch is invalid. Core selects the valid chain that has the most chainwork. Assume that the reference has the data of the branch blocks. A branch block that has more chainwork than the reference tip is then invalid, or it descends from an invalid block. The monitor follows parent hashes from the rejected tip and uses the `getblockheader` chainwork to find the lowest such block. It names this block. The first invalid block is between the branch start and the named block. When no branch block has more chainwork than the reference tip, the monitor names the `invalid` tip. The finding also holds the branch start height and the `invalid` tip. Before it grades the finding, the monitor checks that the local tip from the start of the poll and the rejected tip are still in the local active chain. It takes the named block's depth from the depth of that rejected tip and the difference in their heights. If a branch check fails, the comparison is `inconclusive`.
- A verdict conflict is `confirmed` only when all of these conditions are true. Otherwise it is `suspected`.
  - The rejecting verdict is a consensus verdict: the local category `consensus-invalid`, or the reference status `invalid`.
  - The accepting node has the block at a depth of `--confirm-depth` or more in its active chain. For (b), the depth applies to the named block. The first invalid block is at that depth or deeper.
  - The accepting chain has more chainwork than the rejecting chain.
- These conditions are also `suspected`:
  - The active chains have different hashes at the height `min(local height, reference height) + 1 - confirm depth`. The monitor finds the last common height by bisection.
  - The local tip stays at one height for `--stall-polls` polls in which both nodes answer. In each of these polls, the reference tip is above the local tip. The finding stays while the last `--stall-polls` polls meet these conditions. A reference tip that is above the local tip in fewer polls MUST NOT cause a finding.
- The poll status is `confirmed` only when each reference is `confirmed`. Otherwise a `confirmed` reference counts as `suspected`, and the poll status is the highest reference status in the order `clear`, `inconclusive`, `suspected`.
- Each poll writes one JSON line. The line gives the overall status and an entry for the local node and each configured reference. A node's entry gives its tip, chainwork, and software version only after a successful read. A successful local read also gives `quarantined` and `unsaved_record`. When the local read fails, the poll is `inconclusive` and `local` holds only `error`. The monitor skips the reference comparisons and gives each reference `inconclusive` with a null `node`. A failed reference read also gives that reference a null `node`. The line gives the settings `confirm_depth`, `stall_polls`, `poll_budget_secs`, and `set_quarantine`.
- A verdict conflict gives the block hash, height, and parent, both verdicts, and the depth in the accepting chain. A buried chain difference gives the height, both hashes, and the last common ancestor. A stall gives both tip heights and the number of polls in the stall.
- The monitor cuts each text that a node sends to 256 bytes, and it replaces each control character with `?`. These texts are the software version, the `chain` name, the `unsaved_record` reason, and an RPC error message. The status line holds no other text from a node. An error report has at most 512 bytes.
- A block hash has 64 lowercase hexadecimal digits. A chainwork has 1 to 64 lowercase hexadecimal digits. A height is at most `0x7fffffff`. Any other value makes the reply malformed. A `getblockheader` reply whose `hash` is not the requested block hash is also malformed.
- Each reply is at most 8 MiB. Each request has one deadline for the connection, the request, and the full reply. Host name resolution is not in the deadline. An IP address in the URL removes this step. The monitor tries each address of the host in turn until one accepts the connection or the deadline ends. The monitor parses only the `Content-Length` body. It stops reading when it has that body. The last read can also get bytes after the body, and the monitor ignores them. It refuses a reply with a `Transfer-Encoding` other than `identity` when the header ends.
- A reply holds at most 32 levels of arrays and objects. The reply object is level 1. The monitor counts the levels in the bytes of the reply, outside strings, before it parses the reply. It refuses a deeper reply as malformed. Such a reply thus never reaches the parser.
- Each poll has a time budget of twice `--interval-secs`, and not less than `--request-timeout-secs`. When the budget ends, the monitor starts no new request. Each node that it did not read is `inconclusive`. The quarantine request (`CORE-09`) is not part of the budget.
- A reference that the monitor does not read to the end has no finding. A failed request, a malformed reply, or the end of the budget in the middle of the comparison makes the reference `inconclusive`. The monitor drops each finding that it already graded for that reference. This includes a `confirmed` finding.
- Each poll examines at most 16 invalid tips for each node and 64 rejection entries. The monitor keeps no history except the last `--stall-polls` heights and one fact about its quarantine request: whether the request has no answer (`CORE-09`).
- Credentials come only from auth files. The monitor reads the auth file again for each request. Thus a node that restarts with a new cookie keeps working. An auth file that cannot be read makes the poll `inconclusive`. The monitor refuses an RPC URL that contains `@` before it does other URL checks, and the error does not show that URL. Logs and status lines do not contain credentials.
- Limit: Core does not tell why a block is invalid. `invalidateblock` on a reference node has the same result as a consensus rejection. Thus the operator MUST NOT use `invalidateblock` on a reference node. A real block gets a local `consensus-invalid` verdict only through a consensus defect. Thus only the fake RPC tests prove the (a) path to `confirmed`.
- Limit: the node records no header rejection (`ARCH-09`). A divergence in a header rule thus never exceeds `suspected`. It can show only as a stall or as active chains that differ at a buried height.
- Limit: direction (b) starts from the `invalid` tip of the reference, and the local active chain must hold that tip. After a local reorganization that removes the tip block, the monitor finds no verdict conflict for that branch, although the local active chain can still hold a lower block of it. The reference never learns a header on top of an invalid block (`bad-prevblk`), so this state does not heal. The reference is then never `confirmed` through that branch, and the monitor sends no quarantine request for it. When the reference has no other finding, it shows as `inconclusive` once the local tip is `--confirm-depth` blocks or more above the reference tip.
- Limit: the monitor uses plain HTTP. A party on the network path can read the credentials and change the replies. Such a party can cause a `confirmed` status, and a quarantine request with `--set-quarantine`. Use loopback or a protected tunnel. The monitor refuses a non-loopback plain-HTTP URL unless the operator passes `--allow-insecure-remote-rpc`.
- Proof: the unit tests in `tools/divergence-monitor/src/monitor.rs` and `tools/divergence-monitor/src/rpc.rs` use fake RPC nodes. `tools/divergence-monitor/tests/suite.rs` uses pinned Core 31.1 (`CORE-01`) and a bitcoin-rs node.

### `CORE-09`: Quarantine request on confirmed divergence

- **Owner**: `Monitor::request_quarantine` in `tools/divergence-monitor/src/monitor.rs`. The node owns the quarantine state (`ARCH-09`, `API-39`).
- The monitor calls `setconsensusquarantine` only when all of these conditions are true:
  - The operator gives `--set-quarantine`.
  - The poll status is `confirmed` (`CORE-08`).
  - The local node needs the request. It needs it when it is clear. It also needs it when it holds the quarantine in memory only (`unsaved_record` is not null).
- The request gives the source `divergence-monitor`, a reason that names the direction of the conflict, the block hash and height of the first confirmed finding, and a detail text. The detail text holds the reference name, both heights, both chainworks, and both software versions. The versions are last, so a long version text cannot push the other fields out of the limit.
- The source is at most 64 bytes, the reason is at most 512 bytes, and the detail is at most 1024 bytes. They contain no control characters. The block hash has 64 lowercase hexadecimal digits, and the height fits in a `u32`. A node that sends another block hash sends a malformed reply (`CORE-08`), so the monitor never sends one.
- The request ends at the request deadline only. The poll time budget (`CORE-08`) does not apply to it.
- A node answers a set only after its work in progress ends, and this wait has no upper bound (`API-39`). Thus a request can get no answer while the node holds the quarantine and waits. A request has no answer when the monitor has sent the whole request and reads no byte of a reply. The request deadline can end, or the connection can close or reset. The monitor MUST NOT report such a request as a success. A reply of at least one byte is an answer, also when it is a refusal, an error, or a reply that the monitor cannot read. A failure before the monitor has sent the whole request is an error and not a missing answer, because the node does not hold that request.
- When the node cannot write the record, the set answers `-32603`, and the node stays quarantined (`API-39`, `RCV-16`). The monitor then reads `getconsensusquarantine` and logs the state at error level. It does not report success. The status line shows `unsaved_record`.
- A restart loses a quarantine that is not written. Thus the monitor repeats the request at each `confirmed` poll until the node answers without an error (`RCV-16`). The next rule limits this repeat after a request that has no answer. It does not repeat the request when the node has written the record. A poll that is not `confirmed` does not repeat it. The node still writes the record again at each maintenance tick (`RCV-16`).
- The monitor MUST NOT repeat a request that has no answer while it reads the node as quarantined, because a second set waits at the node too (`API-39`). A `confirmed` poll that needs the request then shows the state that the monitor reads and an error that says that the monitor sent no request. The monitor sends the request again when it reads the node as clear.
- The monitor MUST NOT call `clearconsensusquarantine`, `invalidateblock`, `reconsiderblock`, or another method that changes chain state. Only the operator clears the quarantine.
- The monitor reads the result from `quarantined` and `unsaved_record`, not from `changed`. After a failed request, also a request that has no answer, it reads `getconsensusquarantine` again and reports that state. When this read also fails, the state is unknown, and `quarantine.quarantined` is null in the status line.
- Limit: the monitor keeps the fact that a request has no answer in memory only. A new monitor process does not know it, and it can send one more request.
- Limit: a gateway between the monitor and the node can send its own reply, for example HTTP 504, while the node still waits. The monitor reads that reply as an answer, and it can send one more request.
- Process controls: `tools/divergence-monitor/tests/suite.rs` checks two confirmed polls in one monitor process against the regtest pair. A saved reply needs no second request. An answered `-32603` with an unsaved record requires a retry. When the reference agrees again, the test requires the same durable record until the operator clears it.
- Guarded process control: build `bitcoin-rs` with `--features test-seam`, point `BITCOIN_RS_NODE` at that binary and run `cargo test --locked -p bitcoin-rs-divergence-monitor --features test-seam --test suite` with pinned Core. The test pauses regtest `generateblock` after it takes the clear guard and before submission. A blocked staging path keeps the record unsaved. The same monitor must report no reply, then suppress the retry. While the guard is held, `getrpcinfo` must show exactly one waiting set past its request deadline. After release and removal of the write fault, maintenance must persist the original evidence. Agreement must leave it intact until the operator clears it. Neither the gate nor the guarded test is enabled by default.

## Verification boundaries

The binary process harness owns real Core comparisons over RPC, P2P announcements, reorgs, and negotiated transport. Shared fixture/custody checks validate inputs; they do not replace a provisioned process run or close the clause-local gaps. The configured CI/evidence lanes own execution results.
