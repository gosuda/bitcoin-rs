# P2P overlay interoperability test specification

This document specifies the end-to-end integration and verification harness for Tor (onion v3) and I2P overlay networking in `bitcoin-rs` (#1601), implemented by `scripts/run-p2p-overlay-interop.sh`.

## 1. Overview and objectives

`bitcoin-rs` supports peer-to-peer connectivity across privacy overlay networks:
- Tor v3: outbound connections via SOCKS5 proxy with remote DNS resolution (`ATYP=0x03`), inbound hidden service publication via the Tor ControlPort using ephemeral or persisted ed25519-v3 keys.
- I2P: outbound and inbound streaming connections via the I2P SAM (Simple Anonymous Messaging) v3.3 bridge.

### Qualification status

Private-fixture runs proved Tor transport and the initial I2P handshake plus bidirectional header and block exchange. Same-key I2P readmission after a Node A restart remains failed and unqualified. The combined launcher MUST NOT report `PASS` without observed readmission; it exits non-zero before recorder finalization or successful evidence publication (section 5, Phase 5).

An independent SAM-only control reproduced the failure with the pinned i2pd release and no `bitcoin-rs` process. The receiver reused its exact identity, and the original sender root stayed alive. Five connections returned `RESULT=OK` but delivered no exchange within 300 seconds. A later new sender root with a new Destination succeeded. That secondary control changed both sender state and identity, and ran later; it does not isolate the cause or qualify same-key restart.

### Paired restart measurement (#2203, E10)

**Observed result: FAIL before node restart.** In the isolated netid-77 run with i2pd 3.0.0 and Boost 1.90.0, both nodes started and the sender requested its initial dial. The receiver logged `SAM missing remote port`. The [pinned bridge](https://github.com/PurpleI2P/i2pd/blob/137dde2f433b2142eec7a2307608d7d082be086f/libi2pd_client/SAM.cpp#L1309-L1318) sends the peer identity followed by a newline. The node requires `FROM_PORT`. The initial handshake timed out. There is no post-restart node measurement for this run. A paired node result requires a bridge that supplies the port; the harness does not invent one.

The standalone SAM control did complete its initial exchange. At 150,000 ms after each receiver stop, the retained sender connected but delivered neither payload. Both recreated senders delivered the header and block in both directions, first with the original sender identity and then with a new one. These observations do not qualify the node or establish a cause for the retained sender’s timeout.

Use `python3 scripts/overlay-interop.py --private-i2pd /opt/overlay/i2pd --revision <commit> --evidence /tmp/i2pd-run` on a disposable Linux host (when running inside a Git checkout with `git` installed, `--revision` may be omitted to resolve `HEAD`). This separate measurement uses `overlay_i2pd_fixture.sh` to provision **only** the seven private netid-77 routers. It does not attach to an existing SAM service. It requires the i2pd and Boost versions in section 2, free fixture ports (TCP 31101–31107 on the router loopbacks, TCP 31201–31207 and UDP 31203–31209 on localhost), readable `/proc/net/tcp` and child descriptors, Bash, GNU `timeout`, `find`, `stat`, Python 3.11+, Cargo with the locked e2e dependencies cached for offline use, and a built `bitcoin-rs` (`BITCOIN_RS_NODE` or `target/{debug,release}`). Use the full checkout including `tools/p2pk-scan/examples/regtest-p2pk.blocks.hex`. Supply `--revision <commit>` outside Git and CI. No Tor or IVNP executable is needed for this lane.

The node trial uses r0 for the receiver and r1 for the sender. Only if initial bidirectional sync succeeds does it stop the receiver, explicitly disconnect the stale peer without disabling the sender's network, and reopen the receiver's datadir. The published address must match. The sender makes one manual dial 150 seconds after receiver shutdown. A peer alone does not qualify: each side mines a fresh block in turn, and the other side must return the same raw header, tip and full block. Header and block observations are recorded separately, including partial progress on failure.

The runner then measures SAM directly on the same mesh, without a node, even if the node exchange failed. After an initial working stream, it reopens the **same direct receiver Destination** before each trial. If the bridge still has that Destination registered, the control retries only registration with the same key within the original 130-second setup deadline. This does not move the dial time or retry a failed stream. The first trial keeps the sender root alive. The second recreates the root with the original Destination. The third repeats that recreation with a new Destination. Compare adjacent trials only: root lifecycle changes first, then key reuse. Each dial uses the same 150-second offset from its own receiver shutdown, not time since the previous attempt. An offset outside 150–151 seconds fails the pairing. These are elapsed-time controls, not simultaneous connections or a claim that router state is identical across trials.

Each direct stream must identify the expected sender and deliver a fresh challenge plus the fixture's 80-byte regtest header and full block byte-for-byte in both directions. `STREAM STATUS RESULT=OK` without delivery fails. The direct payload checks measure transport only, not Bitcoin validation. `backends.json` records revision, binary digests and fixture inputs. `outcomes.json` separates the node result from each direct trial and records elapsed milliseconds, connection and delivery evidence. An unavailable prerequisite is `BLOCKED` (exit 2); a failed trial is `FAIL` (exit 1). A later successful arm never erases an earlier failure.

The existing `--ivnpd <path> --tor <path>` campaign runs only the IVNP and Tor restart tests and reports them separately. Neither can supply an i2pd result. The paired measurement does not replace the original combined launcher or upgrade its qualification status.

The `run-p2p-overlay-interop.sh` script executes an automated regtest integration suite between two independent `bitcoin-rs` daemon processes, verifying:
1. Strict toolchain and binary pins for external daemons (Tor 0.4.9.14 and official i2pd 3.0.0 release).
2. Wire protocol compliance through a non-invasive, bounded loopback recorder proxy.
3. Transport isolation, ensuring Onion and I2P transports operate independently without IP leaks or cross-transport crosstalk.
4. Bidirectional header and block propagation over both overlay transports.
5. Persistent daemon identity and private key security, including POSIX file mode `0600` and byte-identical key retention across restarts.
6. Fail-closed error handling with honest evidence reporting (schema `bitcoin-rs-overlay-interop-v1`).
7. Child process ownership: every daemon the script launches is signaled and reaped only through a validated Linux pidfd, never by a bare process number (section 3.2).
8. Isolation from operator state: fresh output paths, a minimal child environment, bounded fixture tools, and acceptance guards that cannot be stripped by `PYTHONOPTIMIZE` (section 4).

---

## 2. External daemon pins and build verification

The test harness requires exact, reproducible external daemons. Any version or metadata mismatch causes the script to fail closed immediately.

### Tor pin: release 0.4.9.14
- Requirement: official Tor release `0.4.9.14`.
- Verification: the first line of `${TOR_COMMAND} --version` must match the regular expression:
  ```regex
  ^Tor version 0\.4\.9\.14(?:\s+\(git-[0-9a-fA-F]+\))?\.?$
  ```
- Rejection: pre-release versions (`-alpha`, `-rc`, `-dev`) or different minor/major versions are strictly rejected.

### i2pd pin: official release 3.0.0
- Requirement: official i2pd 3.0.0 release (tag commit `137dde2f`).
- Release artifact: `i2pd_3.0.0-1resolute1_amd64.deb`, sha256 `75365744e1347a6f1ee1d29eca3a6ee41dcd0c7e14c2f015401b283220b2e993`.
- Documented payload digest (not enforced): `usr/bin/i2pd` sha256 `2c77b7af098d385a14e0f19b47dde7f97c046ea8c712ac8521650eafe4cf8dc7`.
- Version output must contain a whole line equal to `i2pd version 3.0.0`. The official release appends a parenthesized numeric protocol annotation, for example `i2pd version 3.0.0 (0.9.71)`, which is accepted. Output must also contain a whole line equal to `Boost version 1.90.0`. The match is on exact version tokens, not substrings, so `3.0.0.1`, `3x0x0`, or `1.90.01` are rejected.
- Verification rule: the script requires the exact 3.0.0 version line. It records the actual binary sha256 in evidence (the payload sha256 above is documentation, not enforced by the script). It fails closed on unresolved `ldd` libraries. No Go toolchain dependency.

---

## 3. Test architecture and topology

The test spins up a private multi-daemon network whose listeners all bind loopback. No overlay daemon uses public bootstrap. Tor runs a private 3-authority plus 3-relay TestingTorNetwork on loopback. I2P runs seven i2pd routers on netid 77 with distinct 127.0.77.x addresses and a ZIP of their own RouterInfos. Any public FallbackDir, public reseed URL, or non-loopback port fails closed.

### Components
1. Tor process: starts with loopback `ControlPort` (cookie authentication enabled) and `SocksPort`.
2. Seven i2pd routers start on netid 77 with distinct 127.0.77.x addresses and loopback SAM ports.
3. Loopback recorder proxy (`overlay_recorder.py`): transparent `asyncio` proxy positioned between the nodes and the overlay daemons. It captures wire observations to a JSON file. Its deadlines bound negotiation and writes. They never bound the lifetime of an established connection:
   - Bounded: SOCKS5 handshake reads and SAM lock-step negotiation are bounded by `IO_TIMEOUT`. Each command and reply up to `SESSION CREATE` or `STREAM CONNECT`/`STREAM ACCEPT` and every `drain` into a peer wait at most `30.0`s. The one exception is the reply to an exact `SESSION CREATE`, which waits at most `135.0`s (`SESSION_CREATE_TIMEOUT`). That bound is the live transport's 120 s `SESSION CREATE` deadline (`crates/p2p/src/overlay/sam.rs`) plus margin, so the recorder never ends a root the node is still entitled to wait for. No other reply and no write drain uses the longer bound, and it is not an idle timer. A peer that does not accept a write within `30.0`s ends that connection.
   - Unbounded while idle: an established SAM session root and an established relayed stream (Tor SOCKS stream, `STREAM CONNECT`, `STREAM ACCEPT`) stay open across any idle period. The session root keeps observing later commands such as `NAMING LOOKUP`, redacting `DESTINATION` and `PASSWORD` exactly as before, and passes replies through raw.
   - Teardown: EOF, reset, or a failed bounded write in either direction cancels the other direction and closes both sockets, so the node and the daemon each see the close. Each connection handler is a task owned by the `TaskGroup` in `amain()`. On `SIGTERM`, `amain()` closes the listeners to stop accepting, cancels every handler, and then waits for each listener to close within `CLOSE_TIMEOUT`. The recorder process itself is a child owned by the script (section 3.2). Its `cleanup` trap sends `SIGTERM` through the recorder's validated handle, waits up to 5 seconds, then sends `SIGKILL` through the same handle and reaps it.
   - Non-EOF relay endings from expected connection errors are recorded in the observation snapshot as the exception type and message rather than written to `recorder.log`; none carry payload bytes or SAM lines. Unexpected handler exceptions abort the recorder and log only the exception type to `recorder.log`.
4. Node A (`bitcoin-rs`, service host):
   - Configured with `--onion-proxy 127.0.0.1:<recorder_socks>`, `--tor-control 127.0.0.1:<tor_control>`, `--i2p-sam 127.0.0.1:<recorder_sam>`, `--i2p-accept`, plus `--dns-seeds-enabled=false` (overlay routing rejects DNS seeding).
   - Generates persistent key files: `overlay-fabfb5da/onion.key` and `overlay-fabfb5da/i2p.key` (regtest identity dir; JSON envelope `{version,key,checksum}`).
   - I2P inbound: after `STREAM ACCEPT` returns `RESULT=OK`, the bridge writes `<destination> [FROM_PORT=<n>] [TO_PORT=<n>]`. The live accept path (`accept_sam` in `crates/p2p/src/overlay/sam.rs`) parses the destination, requires `FROM_PORT` as a `u16`, and ignores `TO_PORT`. A missing, duplicate, non-numeric, or overflowing `FROM_PORT` rejects the stream. There is no fallback port on this path.
5. Node B (`bitcoin-rs`, dialer):
   - Configured with `--proxy 127.0.0.1:<recorder_socks>`, `--onion-proxy 127.0.0.1:<recorder_socks>`, `--i2p-sam 127.0.0.1:<recorder_sam>`, `--v2transport=false`, plus `--dns-seeds-enabled=false` (overlay routing rejects DNS seeding; `--proxy` alone does not enable onion routing).

### 3.1 Observation persistence and the completion protocol
An observation snapshot is only evidence once the runner has verified the recorder's finalized snapshot and completion marker. The recorder accumulates observations in memory and publishes once at finalization:

- **Failure handling.** An expected connection error is recorded in the in-memory observation state and closes that connection while the recorder keeps running. An unexpected exception in a connection handler aborts the recorder's task group, skips snapshot publication, logs the failure to `recorder.log`, and exits `1`. A failed listener close, lingering handler, or failed snapshot or marker write at finalization likewise logs to `recorder.log` and exits `1`. The marker is written only after the snapshot write succeeds, and the runner verifies both before reading any observation.
- **Publication only at finalization.** During the run the recorder writes no observation file. Finalization writes the snapshot to `<workdir>/protocol_observations.json` (temp file in the same directory, `fsync`, atomic rename). It then writes `<workdir>/protocol_observations.done` (temp file in the same directory, `fsync`, atomic rename) containing `schema: "bitcoin-rs-overlay-observations-v1"`, `complete: true`, the snapshot's byte length (`observations_bytes`), and its SHA-256 (`observations_sha256`). An aborting handler or listener-close failure skips both writes, and a failed snapshot write skips the marker, so no valid snapshot and marker pair is produced.
- **Stale files never count.** An explicit `--workdir` must have been absent or empty when the run began (section 4). So no earlier run's snapshot or marker can exist in it, and the runner deletes nothing to make that true.
- **Bounded wind-down.** There is no overall finalize grace in the recorder. On `SIGTERM`, the recorder closes its listeners, cancels every handler (each closes its sockets within `CLOSE_TIMEOUT`, 5 seconds), waits up to `CLOSE_TIMEOUT` (5 seconds) per listener for `wait_closed`, and fails if any handler is still running. A listener-close timeout or lingering handler prints to `recorder.log` and exits `1` without publishing a snapshot or marker. The runner waits up to 20 seconds for the recorder to exit, then sends `SIGKILL` through its handle, which fails finalization.
- **Runner-side gate.** Immediately after the bounded post-restart readmit, the runner calls `finalize_recorder` (Phase 5; a run without its required peer already failed). This runs before the first observation read. For each of the two recorders (A and B, one per SOCKS/SAM proxy pair), it sends `SIGTERM` through the recorder's validated handle. It waits up to 20 seconds for the exit, then sends `SIGKILL` through the same handle, which fails finalization. It reaps the recorder with `wait` only after the handle observed the exit. Each recorder's exit status is copied out before the next one is stopped, because the shell keeps only the latest reap's status. Both must have exited `0` (a recorder that was already gone has no status and fails the run). Each must have a marker whose schema is `bitcoin-rs-overlay-observations-v1`, whose `complete` is `true`, and whose recorded length and SHA-256 match the snapshot bytes actually read. Any mismatch fails the run. Only then are the two snapshots merged and the SOCKS/SAM observations read. Only a run that passes this gate can print `overlay interop: PASS`.
- **Normal exit.** A completed run stops the recorder with `SIGTERM`. The recorder handles this by stopping its listeners, cancelling handlers (each closes its sockets within `CLOSE_TIMEOUT`), publishing the snapshot and marker, and exiting `0`. The script's `cleanup` trap still owns the recorder for every earlier failure path.

### 3.2 Child process ownership
A process number is a name that the kernel reissues once the process is reaped. `kill -0`, or a parent-pid read followed by a numeric `kill`, cannot prove that the name still means the launched child at the instant of the signal. The script therefore never signals by number:

- **Capability gate.** Before any daemon is launched, the script runs a self-test of its private process-ownership helper. The helper is an inline script for the same `python3` the runner already uses (standard-library `os.pidfd_open`, `signal.pidfd_send_signal`, and `select.poll`; no dependency and no generic supervisor). It needs Linux 5.3 or newer, Python 3.11 or newer, and a `/proc` that belongs to the script's pid namespace. A host that cannot supply them fails closed with exit `1` and an explicit message, and the caller records the run as `BLOCKED`.
- **Identity at launch.** Immediately after each launch the script records the child in its owner table as `pid -> start time`. The start time is field 22 of `/proc/<pid>/stat`. The shell reads that file itself, before it spawns anything else. So the only child of the script that can carry the number is the one just launched, and a process that reused the number would have another parent. The parent must be the script's own pid, and the state must not be zombie or dead. Parent, pid, and start time name exactly one process. A child that already exited, or is not a live child of the script, cannot be recorded and stops the run. No helper process is involved at this step, so a helper can never be mistaken for the launched child. The stop-time helper additionally refuses to treat its own pid as an owned child. Tor net processes, i2pd routers, the recorder, and every `bitcoin-rs` node are background commands owned the same way. Each i2pd router starts with `--datadir` on argv, so the owned pid is the daemon itself. Each is started through `env -i` with a minimal environment (section 4). The backgrounded subshell `exec`s `env`, which `exec`s the daemon, so the recorded pid and start time are the daemon's own.
- **Validation before any signal.** Every stop opens a fresh pidfd, then reads `/proc/<pid>/stat`, then reads the pidfd's `fdinfo`. A `Pid:` that still equals the number after the `/proc` read proves the number belonged to the handle's process throughout, so the parent and start time read are its own. They must equal the recorded identity. If the number is absent, already reaped, or now names another process, the owned child no longer exists (including with the right parent but a different start time). Nothing is signaled and the entry is dropped as `gone`.
- **Signal, wait, and kill only through the handle.** `SIGTERM` is sent with `pidfd_send_signal` and the handle is polled for exit. It polls readable when the process exits, so a number reissued after validation is harmless. Every wait is finite. A child that has not exited when its `SIGTERM` budget ends gets `SIGKILL` through the same handle and a second finite wait. Budgets: Node A restart 15 s then 5 s; recorder finalization 20 s then 5 s. Also `cleanup` and final daemon teardown run 5 s then 5 s, applied to all owned children together.
- **Reaping.** The shell calls `wait` only for a child whose exit the handle observed, so the call cannot block. The status value decides only the recorder's finalization, and the Node A restart requires that its exit was observed. A child reported `gone` is not waited on and has no status. Reaped and gone children leave the owner table, so a finished child is never addressed again.
- **Unkillable or unverifiable children.** A child still running after `SIGKILL` and its wait is reported on stderr as stuck (for example in uninterruptible kernel sleep). A child whose ownership could not be verified is also reported as stuck. It is never waited on and never signaled by number. The run fails: the teardown before `PASS` exits `1`, and `cleanup` forces a non-zero exit status. The workdir is kept while any child remains unconfirmed, including when `--keep` was not set.
- **No group signals.** The script uses no numeric `kill`, `killall`, `pkill`, or process-group signal, so it cannot touch itself, its caller, or an unrelated process.

### 3.3 SAM lifecycle implemented by the live transport
The live owner is `crates/p2p/src/overlay.rs` (`OverlayTransport::start`) with workers in `crates/p2p/src/overlay/sam.rs` (`run_sam`) and `crates/p2p/src/overlay/tor.rs` (`run_tor`); identity persistence is `crates/p2p/src/overlay/identity.rs`. The legacy `crates/p2p/src/sam.rs` (`SamSession`/`PendingRoot`/`ROOT_READINESS_BUDGET`/`I2P_STARTUP_BUDGET`) is not the node runtime path and is not documented here.

- **Startup is synchronous on keys, asynchronous on the bridge.** `OverlayTransport::start` validates the config, then reads `identity_dir/onion.key` (when `tor_control` is set) and `identity_dir/i2p.key` (when `i2p_accept` is set) synchronously via `identity::read`. A damaged or unreadable key file fails startup; only a missing file selects generation. It then spawns one worker per configured service (`run_sam` for `i2p_sam`, `run_tor` for `tor_control`) and returns the join handles immediately. It does not wait for bridge readiness. Successful startup therefore does not imply I2P readiness.
- **SAM worker retries until cancelled.** `run_sam` loops until the service shutdown latch or session cancel fires. Each iteration opens a fresh control connection (`SETUP_TIMEOUT` 10 s per setup step) and negotiates `HELLO` (`MIN=3.1 MAX=3.3`). It generates a `DEST` (`SIGNATURE_TYPE=7`, Ed25519) only when `i2p_accept` is set and no key exists, and persists it once via `identity::create` (`<datadir>/overlay-<magic>/i2p.key`). It then sends `SESSION CREATE STYLE=STREAM` with a 120 s deadline, followed by `NAMING LOOKUP NAME=ME`. On success it publishes the `Session` (id plus liveness flag plus local `PeerEndpoint`) under the transport lock and heartbeats it (`PING`/`PONG`, `SETUP_TIMEOUT` per round trip). On any failure it retires the published session, wakes its streams, backs off (1 s doubling to 60 s), and retries. No per-root readiness budget, no `PendingRoot`, and no startup owner deadline exist on this path.
- **Tor worker is symmetric.** `run_tor` authenticates (`NULL` or `SAFECOOKIE` via `tor_cookie`) and issues `ADD_ONION`. It persists `onion.key` once, publishes the local onion endpoint, and heartbeats with `GETINFO`. Loss clears the endpoint and retries with the same backoff.
- **Limits.** This design bounds the client; it does not make the bridge ready. The private-fixture runs in section 1 proved the initial I2P handshake and bidirectional exchange; only same-key readmission after a Node A restart remains failed and unqualified. The recorder (section 3) bounds the reply to `SESSION CREATE` (`SESSION STATUS` included) at its 135 s `SESSION_CREATE_TIMEOUT` and every other SAM negotiation read at its 30 s `IO_TIMEOUT`. A bridge that legitimately answers inside the node's 120 s deadline is therefore severed by neither the recorder nor the node.

---

## 4. Security and sanitization rules

To prevent secret leakage in logs, test output, or committed artifacts:
- Private key files:
  - Located at `<datadir>/overlay-<magic>/onion.key` and `<datadir>/overlay-<magic>/i2p.key` (regtest: `<datadir>/overlay-fabfb5da/onion.key` and `<datadir>/overlay-fabfb5da/i2p.key`). Each file is a JSON envelope `{"version":1,"key":"...","checksum":[...]}`; the I2P `key` is the private destination (I2P base64 alphabet) whose public prefix hashes to the `.b32.i2p` address.
  - Must have POSIX permissions mode `0600` (`-rw-------`). Any other permission triggers immediate test failure.
  - Reader contract on Unix (`overlay/identity.rs::read`, for I2P destination load and Tor onion key load): the key path is opened once with `O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK`. That single handle is then type-checked and read. A mode with any group/other bits is refused, never repaired. A final-component symbolic link (dangling ones included) is refused, so its contents are never supplied as a key. A directory, FIFO, or any other non-regular file is refused, and `O_NONBLOCK` keeps a FIFO from blocking the open. A refused path is an error, never an absent key, so it never selects key generation; only a missing path does. A reused regular file with another mode is refused with `overlay identity file must be private (0600)`; no permission change is attempted. Content and existing no-overwrite creation are unchanged, and no error text carries key material.
  - Unix limits: `O_NOFOLLOW` covers only the final path component, so a symbolic link in a parent directory (a linked data directory) is still followed. The type check runs after the open, so opening a planted device node still runs that device's own open. These guarantees come from the Unix open path only. The reader makes no link or permission claim on other platforms, where it is a plain read-only open, and this document records no gate for them.
  - I2P key generation contract (only when `i2p.key` is absent): after `HELLO` succeeds (the live transport accepts `VERSION` `3.1`, `3.2`, or `3.3`; i2pd 3.0.0 replies `3.3`), the node sends exactly `DEST GENERATE SIGNATURE_TYPE=7`. SAM defaults an omitted signature type to DSA-SHA1, and type `7` is Ed25519, so the node selects it explicitly even though some bridges also accept and default to `7`. The standard success reply is `DEST REPLY PUB=<public> PRIV=<private>` and carries no `RESULT` (SAM v3 specification). This is the only SAM reply read without `RESULT=OK`: `HELLO REPLY`, `SESSION STATUS`, `NAMING REPLY`, and `STREAM STATUS` still require it.
  - `DEST REPLY` handling: the live transport (`establish_sam_session` in `crates/p2p/src/overlay/sam.rs`) accepts any reply starting with `DEST REPLY `, splits on ASCII whitespace without quote parsing, reads only `PRIV` (refusing a missing or duplicate `PRIV`), and does not check `RESULT` or `PUB`. It stores the extracted `PRIV` in the worker's key state and passes it to `identity::create`, which validates the private destination (I2P base64 decode, certificate-declared public prefix length, and total length bounds) before creating any file or temporary file. Because the worker keeps that stored value on failure, subsequent retries skip `DEST GENERATE` and fail again in `identity::create`. Errors return fixed messages and never reflect `PUB`, `PRIV`, or any other reply text. The recorder relays `DEST REPLY` unmodified and observes only commands, so the reply, `PRIV` included, never enters the observation snapshot or evidence.
  - Key file contents are never echoed, printed, or saved in evidence.
  - Restart identity reuse is proven by calculating `sha256sum` locally in memory before and after restart, asserting identical digest output.
- Isolation from operator state:
  - Fresh outputs: an explicit `--workdir` must not exist, or must be an empty directory owned by the caller (never a symbolic link), and `--evidence` must not exist. Both are decided right after argument parsing, before any directory, port, file, or child exists. A violation exits `2` with nothing created, deleted, or overwritten. The workdir is created (or tightened) to mode `0700` and made absolute, and the evidence file is written with exclusive create. The two fixture helpers (`overlay_tor_fixture.sh`, `overlay_i2pd_fixture.sh`) repeat the empty-directory check on their own directories before their first write and refuse symbolic links.
  - Child environment: every child starts through `env -i` with only `PATH`, `LD_LIBRARY_PATH` (when set), and a task-owned `HOME` (and `TMPDIR`) under the workdir. This covers Tor net, i2pd mesh, both recorders, and both nodes. No `BITCOIN_RS_*` variable (for example `BITCOIN_RS_RPC_PUBLIC_BIND` or a connect setting), no proxy variable, and no other operator variable reaches a fixture or node. Tor also reads an empty task-owned `--defaults-torrc`, so no operator `torrc-defaults` applies. The RPC client runs `curl -q --noproxy '*'`, so neither `~/.curlrc` nor a proxy variable can carry the RPC credentials off the loopback listener.
  - Bounded fixture tools: `tor-gencert` and `tor --list-fingerprint` run under `timeout -k` (`SIGTERM` after 60 s, `SIGKILL` 5 s later). They fail the run with their own exit status (`124` timed out, `137` killed). i2pd key generation has no natural exit, so it runs for 15 s and `SIGTERM` ending it (exit `124`) is the expected outcome. An i2pd that ignores `SIGTERM` is killed 15 s later (exit `137`) and fails the run. The fixtures' children are never left running.
  - Acceptance guards: every check in the runner's embedded Python is an explicit `sys.exit` failure, never an `assert`. This covers peer, marker, SAM gate, readmit, wire, and evidence validation, so `PYTHONOPTIMIZE` cannot strip it.
- Wire sanitization:
  - SOCKS5 username/password authentication frames (RFC 1929) are passed through to the backend but never logged or stored.
  - SAM `SESSION CREATE` commands contain private destination keys. The recorder sanitizes `DESTINATION=<privkey>` to `DESTINATION=[REDACTED]` and `PASSWORD=<pass>` to `PASSWORD=[REDACTED]`.
- Evidence hashes:
  - The evidence JSON records `sha256(onion_address)` and `sha256(i2p_destination_b32)` under labels `onion_service_id_sha256` and `i2p_destination_sha256`.

---

## 5. Execution flow and assertions

The script proceeds through five sequential phases:

### Phase 1: Environment and binary qualification
1. Fresh outputs (section 4), decided right after argument parsing and before the self-test, any port, directory, file, or child exists. An explicit `--workdir` must not exist or must be an empty directory owned by the caller, and `--evidence` must not exist, otherwise the script exits `2` with nothing created.
2. Process-ownership self-test (section 3.2): Linux pidfd support is proven before anything is launched.
3. Strict Tor release regex check.
4. tor-gencert executable check plus i2pd 3.0.0 version and library checks, with actual binary digests recorded.
5. Allocation of free loopback ports for the Tor net and the i2pd mesh (no pinned SAM port).
6. Creation of the workdir (a new `0700` directory, or the validated empty one tightened to `0700`, then made absolute) and of the configuration files in it.

### Phase 2: Daemons and node startup
Every launched child (Tor net, i2pd mesh, the recorders, and each node) starts under a minimal environment (section 4) and is claimed immediately after launch (section 3.2).
1. Private Tor net spawned: authorities reach consensus, relays publish, client bootstraps 100 percent, all bounded and owned.
2. Private i2pd mesh spawned: seven routers on netid 77 with distinct 127.0.77.x addresses, reseed ZIP built from their own RouterInfos, SAM ports polled.
3. Tracked `scripts/overlay_recorder.py` spawned, providing recording proxies for SOCKS and SAM 3.3.
4. Node A started with `--onion-proxy`, `--tor-control`, `--i2p-sam`, `--i2p-accept`, and `--dns-seeds-enabled=false`. The script waits for Node A's `getnetworkinfo` to publish both a `.onion` address and a `.b32.i2p` address.
5. Disk permissions of Node A private key files verified to be `0600`.
6. Initial 5 blocks mined on Node A via `generatetoaddress`.
7. Node B started with `--proxy`, `--onion-proxy`, `--i2p-sam`, and `--dns-seeds-enabled=false`.

### Phase 3: Leg 1, isolated Tor onion transport
1. Node B connects to Node A via `addnode "<onion_address>:18444" "add"`.
2. Height catch-up polled on Node B until height 5.
3. Tip hash equality verified between Node A and Node B.
4. Peer isolation verified:
   - Node B has exactly 1 peer, with `network == "onion"` and `inbound == false`.
   - Node A has exactly 1 peer, with `network == "onion"` and `inbound == true`.
5. Bidirectional block and header propagation:
   - Node A mines 3 blocks, then Node B catch-up is polled to height 8.
   - Node B mines 2 blocks, then Node A catch-up is polled to height 10.
   - Tip hash equality verified.
6. Transport isolation teardown:
   - Node B removes and disconnects the onion peer.
   - Both Node B and Node A peer tables are polled until completely drained (0 active peers).

### Phase 4: Leg 2, isolated I2P transport
1. Pre-condition assertion: both Node B and Node A have 0 active peers.
2. Node B connects to Node A via `addnode "<i2p_b32_address>:18444" "add"`.
3. Peer isolation verified:
   - Node B has exactly 1 peer, with `network == "i2p"` and `inbound == false`.
   - Node A has exactly 1 peer, with `network == "i2p"` and `inbound == true`.
4. Bidirectional block and header propagation:
   - Node A mines 2 blocks, then Node B catch-up is polled to height 12.
   - Node B mines 2 blocks, then Node A catch-up is polled to height 14.
   - Tip hash equality verified.
5. The I2P leg is deliberately not torn down. Node B's I2P peer stays up into the restart. Phase 5 therefore starts from a live session that stopping Node A leaves stale on Node B (I2P sends no remote FIN). That peer is removed only by the explicit disconnect in Phase 5 step 2.

### Phase 5: Restart identity reuse, bounded readmit, and protocol observations
1. Node A stopped through its validated handle with `SIGTERM` and a 15-second bounded deadline, falling back to `SIGKILL` through the same handle with a 5-second bounded wait. The run fails unless the handle observed the exit. The process is then reaped.
2. Explicit disconnect on Node B: the stale peer's id is read from Node B's `getpeerinfo`, and the run fails if none is listed. Node B issues `disconnectnode` for that id (manual, no automatic retry), and Node B's peer table is polled until it holds zero peers (`peer_zero_observed`).
3. Node A restarted with the preserved datadir, so it reuses the same onion and I2P keys.
4. Published onion and I2P addresses from `getnetworkinfo` asserted to match pre-restart addresses byte-for-byte.
5. Key file mode `0600` re-verified on disk, and local SHA-256 digests of the private key files compared and asserted identical (same-key restart).
6. Post-restart Node A root readiness, then a transient lookup gate. No `SESSION STATUS` request is sent, because per SAM 3.3 `SESSION STATUS` is a reply to `SESSION CREATE`, not a command. After Node A is reaped (old process gone), the launcher records the baseline maximum `sam_session_create_ok ordinal=N` in the Node A recorder log (`recorder.log`, anchored `^sam_session_create_ok ordinal=[0-9]+$`). This runs before the restart launch. Each recorder process holds its own ordinal starting at 0, with one flushed line emitted per validated `SESSION CREATE` OK (`SESSION STATUS RESULT=OK`, exact token match). It emits no `DESTINATION`, `PASSWORD`, `VALUE`, or key. The run fails closed unless the baseline parses to an integer `>= 1`, which shows Node A established its root before restart. After restart the launcher waits (existing per-operation timeout) until that log holds a greater ordinal value. That proves a fresh post-restart Node A-owned `SESSION CREATE` received `RESULT=OK` through the owned recorder channel. Only then a fresh transient connection to the second i2pd router's SAM bridge negotiates `3.3` (`HELLO REPLY RESULT=OK` with `VERSION=3.3`, exact token match). It creates `SESSION CREATE STYLE=STREAM DESTINATION=TRANSIENT` (`SESSION STATUS RESULT=OK`, exact token match, then the socket is closed cleanly). It then looks up Node A's `.b32.i2p` name (`NAMING REPLY RESULT=OK`, exact token match, exactly one `VALUE`). The returned destination is decoded strictly (I2P base64 alphabet), its length must equal the size its certificate declares, and the base32 of its SHA-256 must equal Node A's published address. The transient `CREATE OK` proves bridge liveness only and never substitutes for the Node A root ordinal. All reply checks use exact field-grammar token equality (`RESULT` equals `OK`), never substring matching, so `RESULT=OKX` fails. All errors are redacted to `RESULT=<value>` or `UNKNOWN` without echoing any reply body. Invariant: `PASS` requires `now > baseline` on `recorder.log` (A) plus transient `CREATE OK` plus hash-bound lookup. Failure cases: no greater ordinal within the timeout; `HELLO`/`CREATE`/`LOOKUP` `RESULT` not exactly `OK` or `VERSION` not exactly `3.3`. Further failure cases: `VALUE` count not exactly 1; base64, length, certificate-size, or hash-bound mismatch; bridge EOF before a reply. Any failure ends the run before readmit.
7. Bounded manual readmit, only after the root-readiness plus lookup gate. The watcher is constructed before the first dial, so the dial's own failure is not baselined away. Node B then issues `addnode "<i2p_b32_address>:18444" "onetry"` and polls for an outbound I2P peer, with at most 30 attempts spaced 5 seconds apart inside a 300-second budget. Failure retries on a new `outbound connection exited with error` line, and stall retries on the elapsed schedule; both are recorded in `restart-readmit.log`. The readmit flag is set only when Node B actually lists an outbound I2P peer. Its table was empty after the explicit stale disconnect, so this is the restarted Node A. Reaching the attempt cap or deadline without it exits non-zero (after one last observation after final wait). This happens before the recorder is finalized, any evidence is written, or `PASS` is printed. The evidence field `restart.readmit_onetry` derives from that flag, and `automatic_retry_claimed` stays `false`.
8. Recorder finalization (section 3.1): both recorders are stopped through their validated handles (20 seconds, then `SIGKILL`) and reaped. Each recorder's exit status, completion marker, and marker-bound length and SHA-256 of its snapshot are verified. Any failure here ends the run before an observation is read.
9. Wire observation protocol assertions, read only from the verified snapshot:
   - SOCKS5: at least one connection with `atyp == 3` (`0x03`), `domain_length == 62` (`0x3e`), `target_domain` ending with `.onion`, and `direction == "outbound"`.
   - SAM: `HELLO VERSION` requested, negotiated version `3.3`, sanitized `SESSION CREATE`, `NAMING LOOKUP` observed, `STREAM CONNECT` observed, `STREAM ACCEPT` observed.
10. Evidence JSON emitted with schema `bitcoin-rs-overlay-interop-v1`, written with exclusive create (an existing path is never overwritten). The SOCKS observation is recorded as the decimal fields `socks_atyp` and `socks_domain_length` only.
11. Remaining daemons (Tor net, i2pd mesh, Node A, Node B) stopped and reaped through their validated handles (5 seconds, then `SIGKILL` and 5 seconds). A child that cannot be shown to have exited fails the run before `PASS`.
12. Script prints `overlay interop: PASS` and exits 0.

---

## 6. CLI usage and operator configuration

### Command-line arguments
```bash
./scripts/run-p2p-overlay-interop.sh \
  --tor-command <path-or-cmd> \
  --tor-gencert-command <path-or-cmd> \
  --tor-gencert-sha256 <64-hex> \
  --i2pd-command <path> \
  [--bitcoin-rs-command <path>] \
  [--workdir <dir>] \
  [--evidence <path>] \
  [--timeout-seconds <n>] \
  [--keep]
```

| Flag | Required | Default | Description |
|---|---|---|---|
| `--tor-command` | Yes | none | Command or path to Tor binary (pinned to release 0.4.9.14). |
| `--tor-gencert-command` | Yes | none | tor-gencert binary from the same 0.4.9.14 release. |
| `--tor-gencert-sha256` | Yes | none | Expected SHA-256 of the tor-gencert binary (64 hex chars; fail-closed on mismatch). |
| `--i2pd-command` | Yes | none | Path to i2pd binary (pinned to official release 3.0.0; supply the binary path, additional arguments are not parsed). |
| `--bitcoin-rs-command` | No | `target/debug/bitcoin-rs` | Path to `bitcoin-rs` executable. |
| `--workdir` | No | fresh temporary directory | Explicit directory for daemon datadirs and logs. Must not exist, or must be an empty directory owned by the caller; it is created or tightened to `0700` and never cleared (exit `2` otherwise). |
| `--evidence` | No | `<workdir>/evidence.json` | Destination path for output evidence JSON. Must not exist; its parent directory must exist (or be the new workdir). Never overwritten. |
| `--timeout-seconds` | No | `240` | Maximum wait deadline in seconds for individual operations. |
| `--keep` | No | disabled | Keep temporary workdir on exit. |

### i2pd binary-path semantics
The `--i2pd-command` value is used verbatim as the executable path (quoted, no shell evaluation); supply the binary path, additional arguments are not parsed. Quoting the path supports spaces in a real executable path. Private fixture arguments (i2pd `--datadir`/`--conf`, netid 77, loopback addresses/ports) are appended by the script and fixtures only; caller-supplied arguments can never override them.

### Host prerequisites
- Linux 5.3 or newer with a `/proc` of the script's pid namespace, and `python3` 3.11 or newer providing `os.pidfd_open`, `signal.pidfd_send_signal`, and `asyncio.timeout` (section 3.2). The script checks this before it launches anything.
- No public bootstrap. Every listener binds loopback; Tor runs a private TestingTorNetwork and I2P runs a private netid 77 mesh.
- Free loopback ports for the Tor net and the i2pd mesh.

### Example invocation
```bash
./scripts/run-p2p-overlay-interop.sh \
  --tor-command /opt/overlay/tor \
  --tor-gencert-command /opt/overlay/tor-gencert \
  --tor-gencert-sha256 <64-hex> \
  --i2pd-command /opt/overlay/i2pd \
  --bitcoin-rs-command ./target/debug/bitcoin-rs \
  --evidence ./evidence.json \
  --keep
```

---

## 7. Result semantics: PASS, BLOCKED, and FAIL

The script prints `overlay interop: PASS` only after every assertion holds; a missing prerequisite fails the run and is recorded by the caller as `BLOCKED`.

- `PASS`:
  - All prerequisite binary checks succeeded.
  - Wire protocol observations recorded actual non-fallback packets matching specifications.
  - Exact peer counts, bidirectional block sync, and key retention verified.
  - Output ends with `overlay interop: PASS` and exit code `0`.

- `BLOCKED`:
  - External host environment lacks required capabilities or pinned binaries:
    - Tor binary absent or version does not match release `0.4.9.14`.
    - i2pd binary absent, version is not official 3.0.0, Boost is not 1.90.0, or libraries do not resolve.
    - No free loopback port for the Tor net or the i2pd mesh.
    - Linux pidfd process ownership is unavailable (section 3.2), which is checked before anything is launched.
    - Required private daemons fail to bootstrap within timeout or exit during launch.
    - An output path is not fresh: a nonempty or foreign `--workdir`, or an existing `--evidence` (exit `2`, before anything is created or launched).
  - Fails closed with standard error diagnostic and non-zero exit code (`1` or `2`). The caller records this run as `BLOCKED` with the explicit prerequisite cited.

- `FAIL`:
  - Required binaries were present, but a protocol assertion or security rule was violated:
    - Key file permission mode is not `0600`.
    - Private key content mutated across daemon restart.
    - Peer counts exceeded 1 or showed wrong transport during isolated legs.
    - Wire recorder failed to observe SOCKS `ATYP=0x03` length `62` or SAM `3.3` negotiation.
    - Block tip hash mismatch after mining and propagation.
    - Explicit stale-peer disconnect failed, or Node B's peer table did not reach zero after it.
    - The live SAM gate failed (recorder-A baseline missing or `< 1`; no recorder-A ordinal above the baseline within the timeout; transient session, lookup, or hash-bound destination mismatch).
    - The post-restart I2P readmit was not observed within 30 attempts or 300 seconds, or either recorder exited non-zero or lacks a verified completion marker.
    - A launched child could not be shown to have exited within its `SIGTERM`/`SIGKILL` budgets (reported as stuck, never signaled by number).
  - Exits non-zero immediately.
