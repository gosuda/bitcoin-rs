# Getting started

## Prerequisites

The default build uses [Forge](../CONTRIBUTING.md#forge) with Rust 1.100.1.
Install rustup, Bash, curl, tar and either `sha256sum` or `shasum`.
On macOS, install the Xcode Command Line Tools.
For the supported hosts and Cargo exceptions, see the [setup instructions](../CONTRIBUTING.md#forge).
The workspace minimum is [Rust 1.99.0](policies/source-compatibility.md).

The default build compiles bundled ZeroMQ from source, so it needs C and C++ compilers plus `ar` (`build-essential` on Debian/Ubuntu); no system ZeroMQ headers, `pkg-config`, or `libsodium` are needed. A C compiler stays required without the `zmq` feature (vendored secp256k1 and mimalloc). Building RocksDB requires a C++17 compiler (such as `g++`), `clang`, `libclang-dev`, and `cmake` (`sudo apt-get install -y build-essential clang libclang-dev cmake`).

The default binary is kernel-free. Building the optional `kernel` lane also needs Boost on Debian/Ubuntu:

```sh
sudo apt-get install -y libboost-dev
```

## Build

On a supported host, run `./forge setup` once from the repository root.
On other hosts, skip setup and replace `./forge` with `cargo` in the commands below.
Choose a build command from the table.

| Lane | Command | Purpose |
| --- | --- | --- |
| Default | `./forge build --locked --release -p bitcoin-rs` | Normal binary: RocksDB, `zmq`; no kernel |
| Minimal native | `./forge build --locked --release -p bitcoin-rs --no-default-features` | RocksDB storage, ZeroMQ off |
| Kernel | `CARGO_TARGET_DIR=target/oracle ./forge build --locked --release -p bitcoin-rs --features kernel` | Optional `bitcoinkernel` validation/oracle lane |

Keep the kernel lane in a separate `CARGO_TARGET_DIR` when proving a kernel-free build. BIP324 v2 transport is on by default, as in Bitcoin Core; `--v2transport=false` keeps every connection on v1. See [bip-support.md](bip-support.md).

## Configuration

Precedence, low to high:

1. defaults
2. `--config` TOML
3. `--bitcoin-conf`
4. `BITCOIN_RS_*` environment variables
5. CLI flags

 A later layer overrides only fields it supplies. Network-dependent validation, including mining payout addresses, runs after merge. An empty data directory fails configuration validation because the node fails fast instead of using a silent default directory. Runtime test controls are not public configuration.

Common network names are `mainnet`, `signet`, `testnet4`, and `regtest`; retained aliases are documented by the compatibility contracts.

### Tor and IVNP I2P networking

Overlay networking is opt-in. With no overlay settings, ordinary IPv4/IPv6
connections and DNS seeding retain their defaults. The node does not launch
Tor or an I2P router. The [P2P compatibility policy](policies/p2p-compatibility.md#overlay-transports)
describes routing, persistence, and the evidence boundary.

| CLI option | TOML key | Default and behavior |
| --- | --- | --- |
| `--proxy IP:port` | `proxy` | Unset. SOCKS5 for IP destinations; does not enable onion routing. |
| `--onion-proxy IP:port` | `onion_proxy` | Unset. SOCKS5 for Tor v3 destinations, sent as domain names. |
| `--proxy-randomize-credentials=false` | `proxy_randomize_credentials` | `true`. Require RFC1929 with fresh credentials per connection; `false` selects no-auth SOCKS5. |
| `--onlynet onion,i2p` | `onlynet = ["onion", "i2p"]` | Unset permits IP and configured overlays. Explicit lists restrict manual/automatic outbound paths, listeners, and reconnects. Values: `ipv4`, `ipv6`, `onion`, `i2p`. |
| `--i2p-sam IP:port` | `i2p_sam` | Unset. SAM v3.1–3.3 on an operator-managed `ivnpd`; its usual bridge is `127.0.0.1:7656`. |
| `--i2p-accept` | `i2p_accept` | `false`. Persistent I2P application destination and `STREAM ACCEPT`; requires `i2p_sam`. |
| `--tor-control IP:port` | `tor_control` | Unset. Enables a persistent v3 onion service; requires `onion_proxy`. |
| `--tor-cookie PATH` | `tor_cookie` | Unset selects Tor control NULL authentication; set this to external Tor's 32-byte authentication cookie file and enable SAFECOOKIE on its control endpoint. |
| `--overlay-port PORT` | `overlay_port` | The selected Bitcoin network's default P2P port. Public service port, independent of local forwarding sockets. |

Each option also has a `BITCOIN_RS_` environment spelling using the uppercase
TOML key (for example `BITCOIN_RS_I2P_SAM`). `BITCOIN_RS_ONLYNET` uses a comma
list. These options are available through CLI, environment and TOML;
they do not add `bitcoin.conf` aliases.

All proxy, SAM and control endpoints must be numeric loopback sockets with
nonzero ports. Proxy/router failure never selects a direct connection.
DNS seeds are suppressed when `proxy` is configured or both IP families are
excluded. Ordinary hostname peers are rejected with a general proxy; use
numeric IP endpoints there. Onion destinations never use local DNS.
Human-readable `.i2p` names from `--connect` or `addnode` use IVNP's SAM naming
resolver when available; Bitcoin peer identity is the resulting Destination
hash. Removal matches the name given at add time (or the same numeric endpoint under another spelling).

For an onion `--connect` target or `--onlynet onion`, set `--onion-proxy` even if you already use `--proxy` for IP peers. The node rejects either configuration without an explicit onion route.

For Tor-only outbound operation, start external Tor with a SOCKS port and run:

```sh
bitcoin-rs --onion-proxy 127.0.0.1:9050 --onlynet onion \
  --dns-seeds-enabled=false \
  --connect VALID_V3_SERVICE.onion:8333
```

 To add an inbound onion service, enable external Tor's cookie-authenticated control port and
add `--tor-control 127.0.0.1:9051 --tor-cookie /path/to/control_auth_cookie`.
Tor forwards to a dedicated, unprivileged local listener. Accepted circuits
have opaque `tor-inbound-N:0` connection handles because Tor does not reveal
the remote peer's onion address; they receive no localhost policy exemptions.

Build IVNP using the revision owned by
[`scripts/overlay-interop.py`](../scripts/overlay-interop.py), then run its daemon:

```sh
git clone https://github.com/gosuda/IVNP.git
git -C IVNP checkout "$(python3 scripts/overlay-interop.py --ivnp-revision)"
(cd IVNP && go build -o ivnpd ./cmd/ivnpd)
./IVNP/ivnpd -config /path/to/ivnp.conf
bitcoin-rs --i2p-sam 127.0.0.1:7656 --i2p-accept --onlynet i2p \
  --dns-seeds-enabled=false \
  --connect PEER.b32.i2p:8333
```

The pinned IVNP revision requires Go 1.27 or newer. IVNP owns its router
keys, tunnels and router data directory. bitcoin-rs owns application keys in
`<data-dir>/overlay-<P2P-magic>/i2p.key` and `onion.key`, with create-once
publication, checksums and private Unix permissions. Back up those files to
retain inbound addresses. An existing unreadable/damaged key fails startup;
it is never silently regenerated. SAM control loss invalidates its stream
epoch and reconnects with backoff capped at 60 seconds, reusing a stable key
when inbound I2P is enabled. Persistently added overlay peers use the existing
outbound drain for bounded retries.

`getpeerinfo` reports logical network identities and separate local socket
bindings. `getnetworkinfo` reports configured routes, effective restrictions,
live reachability observations and active inbound service addresses. A live
control service is not evidence of end-to-end Bitcoin interoperability, and
fresh SOCKS credentials alone do not establish anonymity. To test external backends, open [Scheduled](../.github/workflows/scheduled.yml) in GitHub Actions. Select **Run workflow** and set `lane` to `overlay`. The daily schedule does not run this check.

## Storage

RocksDB is the mandatory default storage engine, always compiled into the binary. `fjall` and `redb` are removed from runtime; legacy epoch-2 datadirs are migrated offline using `tools/storage-convert` (see [policies/db-migration.md](policies/db-migration.md)).

```sh
./target/release/bitcoin-rs --storage-backend rocksdb
```

```sh
export BITCOIN_RS_STORAGE_BACKEND=rocksdb
```

## Mempool persistence

Mempool persistence is on by default. Clean shutdown saves eligible mempool transactions to
`mempool-snapshot.dat` in the node data directory. Startup rechecks those
candidates against recovered Chainstate and current policy before serving
requests. Admission ages and operator fee deltas are retained; membership,
derived fees and dependencies are recomputed. Startup logs distinguish no
file, full/partial restore and a rejected file.

To start with a fresh pool while preserving the snapshot, set
`--persist-mempool=false`, `BITCOIN_RS_PERSIST_MEMPOOL=false`, or
`persist_mempool = false` in TOML. This disables saving as well. A corrupt,
unknown-version or wrong-network ordinary snapshot is preserved at startup
and moved intact into a unique `mempool-snapshot-rejected-*` directory when
the next clean shutdown publishes a fresh snapshot. Snapshots are bounded
by a byte budget, defaulting to 64 MiB. Raise it with
`--mempool-snapshot-max-mb=256`, `BITCOIN_RS_MEMPOOL_SNAPSHOT_MAX_MB=256`, or
TOML `mempool_snapshot_max_mb = 256`. There is no separate 100,000-transaction
cap. Choose enough space for serialized transactions and metadata to preserve
the entire live pool; the same budget applies on read. Raising it also raises
the possible memory and I/O cost. Larger pools save complete connected
families until the first family does not fit and log saved/omitted counts; all operator fee deltas
are retained, or saving fails if those overlays alone exceed the bound.
Restore excludes candidates older than fourteen days and runs within a cooperative
timeout, defaulting to at least 60 seconds and scaling dynamically with the configured byte budget
(`max(60, mempool_snapshot_max_mb)`). Raise it with `--mempool-snapshot-restore-timeout-secs=180`,
`BITCOIN_RS_MEMPOOL_SNAPSHOT_RESTORE_TIMEOUT_SECS=180`, or TOML
`mempool_snapshot_restore_timeout_secs = 180`. Multi-generational CPFP packages (e.g.
grandparent, parent, child) are restored atomically in topological order within package
standardness limits. Candidate records persist precomputed BIP16/BIP141 SigOp costs
(version 2 format), validated upfront against standardness limits before script execution.
 Abrupt termination (power loss, crash, kill) does not record a snapshot.
Locally submitted transactions awaiting initial broadcast retain that status
across restart if re-admitted. The existing P2P relay worker retries them in
bounded batches, including after absent peers or queue saturation. A successful
getdata body response completes initial broadcast; `getmempoolentry.unbroadcast`
and `getmempoolinfo.unbroadcastcount` report pending status. Other restored
transactions are not automatically announced.
Power-loss preservation and Core `savemempool`/`importmempool` compatibility
are not provided.

## Start the node

```sh
./target/release/bitcoin-rs --data-dir .bitcoin-rs
```

Important defaults:

| Setting | Default |
| --- | --- |
| network | `mainnet` |
| data dir | `.bitcoin-rs` |
| storage backend | `rocksdb` |
| RPC bind | `127.0.0.1:8332` on mainnet |
| REST | off |
| RPC authentication | Fresh `.cookie` in the data directory (mode `0600` on Unix) |
| dbcache | 450 MiB |
| pruning | off |
| mempool persistence | on |
| txindex | off |
| scriptindex | off |
| Silent Payments index | off |
| fast sync | off |
| metrics listener | off |
| mining payout | unset |

RPC binds to loopback by default. A non-loopback RPC bind requires an
explicit nonempty password (`--rpc-password` or `BITCOIN_RS_RPC_PASSWORD`)
or an operator-supplied `--rpc-cookie` file. The generated cookie is
rotated before each listener starts and cannot be used for a non-loopback
bind without an explicit cookie-file configuration. The legacy public
password `bitcoin-rs` is rejected as a Basic-auth password on every bind;
an operator-supplied cookie file is used as written, so choose its secret
yourself.

The Docker image also keeps RPC on loopback. To serve RPC outside the
container, explicitly set `BITCOIN_RS_RPC_BIND=0.0.0.0:8332` together
with operator-specific credentials. Publish the port only to trusted
clients; Basic auth is not encrypted without a TLS-terminating proxy.
The book chapters [Run with Docker Compose](book/src/run/docker-compose.md)
and [Run on Kubernetes with Helm](book/src/run/kubernetes.md) give complete
deployments with these settings.

`--txindex` enables the Core-compatible transaction index. `--scriptindex=utxo` enables the live script view; `--scriptindex=full` also enables confirmed script history. `--rest=true` enables the unauthenticated Core REST routes on the RPC listener.

`--scripthash-limit` defaults to 25,000 entries per script query (environment
`BITCOIN_RS_SCRIPTHASH_LIMIT`, TOML `scripthash_limit`, bitcoin.conf
`scripthash-limit`). Funding queries bound candidate positions and matching
outputs; UTXO queries bound live locators before resolving coins. Compact-prefix
collisions also consume this work allowance. Esplora returns HTTP 422 with
`scripthash limit exceeded` when the allowance is exceeded, without partial or
estimated statistics. Increase it explicitly to serve larger scripts; the shared
row and byte safety budgets still apply. This setting requires no reindexing.

`--index-bundle-export <dir>` saves the `--txindex` lookup data to a bundle directory, and `--index-bundle-import <dir>` loads a bundle into a `--txindex` that has not started building. The environment variables are `BITCOIN_RS_INDEX_BUNDLE_EXPORT` and `BITCOIN_RS_INDEX_BUNDLE_IMPORT`, the TOML keys are `index_bundle_export` and `index_bundle_import`, and `bitcoin.conf` cannot set them. Both need `--txindex`, and you cannot use both in one run. Each is a one-shot request that runs when the index opens, so remove the setting after the run. A bundle holds only the lookup data, not script-index or block-filter data. The rules, including how an import is checked, are in the [indexing contract](contracts/indexing.md#idx-11-portable-index-bundle).

To enable the experimental Silent Payments index and authenticated
`getblocktweaks` RPC, build with `--features silent-payments` and start
with `--silent-payments`. Use an unpruned data directory. The node rejects
active pruning and previously pruned stores. No `--txindex` is required.
The worker backfills rows from genesis using retained blocks and undo.
Until the index matches the applied tip's
height and hash, even historical queries return an error. The RPC reads
one saved row without reading undo or accepting wallet keys. See
[Silent Payments usage and limits](silent-payments.md).

`--fast-sync` (also `BITCOIN_RS_FAST_SYNC` or `fast_sync` in TOML) relaxes the block-download policy. The node targets 32 full-relay outbound peers instead of 8 (its two block-relay-only slots are unchanged). It fans block requests out as soon as two eligible outbound peers are connected instead of eight. It divides the 256-block download window across the eligible peers with a floor of 8 blocks per peer instead of 16; two peers get 128 each. The 8-block floor is reached at 32 peers. Fast sync raises the shared receive allowance from 64 MiB to 320 MiB and the shared block-image ingress allowance from 384 MiB to 2,176 MiB. The node uses this allowance in addition to the database cache. Consensus validation is unchanged. The mode is opt-in and its throughput has not been measured against the default.

## Check progress

```sh
curl -s --user "$(cat .bitcoin-rs/.cookie)" \
  -H 'content-type: application/json' \
  -d '{"jsonrpc":"1.0","id":"1","method":"getblockchaininfo","params":[]}' \
  http://127.0.0.1:8332/
```

For the tip hash only, use `getbestblockhash` with the same empty parameter list.

[rpc-reference.md](rpc-reference.md) is generated from the RPC registry. It names each surface's support state: `Supported`, `Deviation`, `Implemented (unverified)`, `Extension`, `Disabled`, or `Unimplemented`. The node has no in-tree wallet or private-key custody. Key-free descriptor/PSBT helpers remain available for external signers.

## Capability state

Check which index a route uses before interpreting a miss. `/rest/tx` searches the mempool first. With `--txindex=false`, a miss returns HTTP 404 even for a confirmed transaction. That response does not prove absence from the chain. [contracts/indexing.md](contracts/indexing.md) defines index states, readiness, and query rules.

## Public consumers

### Esplora

Public Esplora routes live under `/api`. Script/address routes require the applicable script-index capability. `/esplora` is the backend superset; `/api/v1` belongs to the external mempool application, not this node.

Example regtest startup:

```sh
./target/release/bitcoin-rs \
  --network regtest \
  --p2p-listen 127.0.0.1:18444 \
  --dns-seeds-enabled=false \
  --scriptindex \
  --data-dir .bitcoin-rs-regtest \
  --rpc-bind 127.0.0.1:18443
```

The wallet-facing contract is [contracts/wallet-facing.md](contracts/wallet-facing.md).

To keep public connections from using management RPC capacity, add
`--public-bind 0.0.0.0:8080`. In this opt-in mode `/api`, `/esplora`, and
REST (when enabled) move to the public port; `--rpc-bind` serves authenticated
JSON-RPC only. Keep the management port on loopback or a trusted network.
The public port preserves both existing Esplora namespaces, including backend
helpers and transaction broadcast; choose exposure accordingly. A public port
does not accept JSON-RPC, even with valid credentials.

`--rpc-max-connections` and `--public-max-connections` each default to 128
and must be positive. The bounds include slow/incomplete requests and idle
keep-alives, with the existing per-source reservation and head/body/idle
timeouts. Separation protects connection capacity; CPU, process descriptor
limits, storage and locks remain shared. Without `--public-bind`, the existing
combined listener and routes remain the default.

These options also resolve through TOML (`public_bind`, `rpc_max_connections`,
`public_max_connections`) and environment variables (`BITCOIN_RS_PUBLIC_BIND`,
`BITCOIN_RS_RPC_MAX_CONNECTIONS`, `BITCOIN_RS_PUBLIC_MAX_CONNECTIONS`), using
the normal file < environment < CLI precedence. Both listeners use the same
chain, mempool, indexes and broadcast gateway.

`--esplora-max-queries` bounds concurrent address/scripthash summary, UTXO,
and history projections across both Esplora namespaces and all listeners of
one node (default 2, positive). It is independent of connection and blocking
JSON-RPC quotas. Saturated queries immediately receive HTTP 503
`expensive Esplora query limit reached`; there is no waiting queue. Tip and
status routes remain outside this quota. Existing per-query script limits
still apply, including HTTP 422 for `ScriptHashLimitExceeded`. Configure it
with TOML `esplora_max_queries` or `BITCOIN_RS_ESPLORA_MAX_QUERIES` as well.
The fixed-name metrics `rpc.esplora.expensive.active`,
`rpc.esplora.expensive.rejected_total`, and
`rpc.esplora.expensive.execution_seconds` report admitted work, overloads,
and admitted execution latency (including failures), without address labels.
This bounds optional work; it does not reserve CPU or storage bandwidth for sync.

A Compose example runs the upstream mempool explorer against these endpoints: [btc-mempool-explorer](../tools/btc-mempool-explorer/README.md).

### REST

`--rest=true` (or `rest=1` in `bitcoin.conf`) serves Core-compatible REST without
authentication on the combined `--rpc-bind` listener by default. With
`--public-bind`, REST moves to that public listener and the RPC port serves
management JSON-RPC only. The CLI option takes an explicit boolean; bare
`--rest` is not the enablement syntax. See [rest-interface.md](rest-interface.md).

### ZMQ

ZMQ endpoint groups are configured with `[[notifications.zmq]]` (`endpoint`, `topics`, optional `hwm`). `getzmqnotifications` reports the live configuration. `bitcoin_rs_wire::zmq` owns topic framing and transport compatibility.

## Datadir compatibility

Follow [policies/db-migration.md](policies/db-migration.md) for authoritative and owner-local format changes. Never treat a schema mismatch as permission to rewrite or delete an operator datadir implicitly.

The durable-root recovery model and its evidence status are owned by [contracts/recovery.md](contracts/recovery.md).

## Measure storage

Storage snapshots are collected by a separate Linux-only tool after stopping
the node:

```sh
./forge run --locked -p bitcoin-rs-storage-footprint -- .bitcoin-rs \
  > ../bitcoin-rs-footprint.json
```

The tool reads filesystem metadata only; it does not open or initialize a DB.
A report must be written outside the measured directory.
A snapshot is a lower bound on peak usage, not a storage-budget verdict.
See [contracts/storage-footprint.md](contracts/storage-footprint.md).

## Validation mode

`--validation-mode` (also `BITCOIN_RS_VALIDATION_MODE` or `validation_mode` in TOML) selects which historical script verification the apply path may skip. Non-script consensus checks always run.

- `assume-valid` (default): Bitcoin Core `-assumevalid` semantics. Scripts are skipped through `--assume-valid-height` only while the active chain contains the pinned network anchor.
- `full`: every script executes; an explicit `--assume-valid-height` fails startup, so omit it and the height resolves to `0`. Every committed block must have executed its scripts. When the stored chain was committed with scripts skipped, or its attestation is missing, the next `full` start rebuilds the chainstate from the stored blocks. It executes every script; this needs an unpruned datadir. A datadir that was pruned stops with `full validation requires an unpruned datadir; restart with --validation-mode assume-valid or resync`.

Startup replay distinguishes cold revalidation from recovery after an accepted checkpoint; [the recovery contract](contracts/recovery.md#rcv-02-ordered-commit-protocol) defines that trust boundary.

```sh
./target/release/bitcoin-rs --data-dir .bitcoin-rs --validation-mode full
```

## Validation engine

`--validation-engine` (also `BITCOIN_RS_VALIDATION_ENGINE` or `validation_engine` in TOML) selects which script-verification engine validation runs on. The node resolves the setting once at startup and passes it to every script-verification seam. `--validation-mode` above is a separate policy and is unchanged.

- `native` (default): the native Rust interpreter. It is compiled in every build.
- `kernel`: Bitcoin Core's C++ engine (`libbitcoinkernel`). Requires a build with `--features kernel` (plus `cmake` and `libboost-dev`). The feature compiles kernel support in; the setting selects it.

Setting `kernel` on a build without the `kernel` feature fails at startup with an unsupported-build error. The error message is: ``validation engine `kernel` is not supported by this build: bitcoinkernel support is not compiled in (enable the `kernel` feature)``. The failure comes before chain state opens or workers start. The node never substitutes another engine silently.

```sh
./forge build --release -p bitcoin-rs --features kernel
./target/release/bitcoin-rs --data-dir .bitcoin-rs --validation-engine kernel
```

Direct `bitcoin-rs-consensus` library callers have no config file, environment, or CLI to set. `kernel::BlockParse::parse(raw, engine)` takes a `bitcoin_rs_consensus::ValidationEngine` value. `kernel::verify_tx_scripts(tx, spent, flags, engine, signature_cache)` and `verify_transaction(..., engine, signature_cache)` take both the engine and a trailing `Option<&bitcoin_rs_consensus::script::SignatureCache>`. Pass `None` for uncached calls. Pass `Some(&cache)` for serial native reuse across multiple passes over the same transaction. When `ValidationEngine::Kernel` is selected, kernel verification ignores the signature cache while running all standard checks, and its behavior is unchanged. Lower-level callers using `PreparedTransaction::verify_input(input_index, flags, signature_cache)` also pass the optional cache reference per call without storing it inside the prepared transaction. That keeps `PreparedTransaction` shareable across parallel input checks during block verification. A binary embedder that wants one setting should resolve `ValidationEngine` itself and pass it down exactly as `bitcoin-rs-node` does.

## BIP360 P2MR regtest experiment

`--bip360-p2mr-experiment` (also `BITCOIN_RS_BIP360_P2MR_EXPERIMENT=true` or `bip360_p2mr_experiment = true` in TOML) makes a regtest node enforce the BIP360 Pay-to-Merkle-Root script-path rule from the genesis block. It is off by default. BIP360 is a proposed soft fork that no public network has activated, so this setting is only for tests on your own regtest network.

The experiment follows BIP360 version 0.13.0. For a single-leaf tree, the control block is one byte. The node checks the commitment and applies the same script rules as for a deeper tree. A failing depth-zero script, such as one with a missing required signature, now invalidates a block. The mempool still rejects these depth-zero spends as a relay policy.

- It works only with `--network regtest`. With mainnet, testnet3, testnet4, or signet the node refuses to start.
- It needs the native engine. With `--validation-engine kernel` the node refuses to start, because libbitcoinkernel does not check this rule.
- It needs a new, empty data directory. On the first start the node writes a `RULE_PROFILE` file there. From then on that data directory starts only with the experiment on, and a data directory created without the experiment starts only with it off. In both cases startup stops with an error that names both settings; nothing is converted or deleted. Keep a separate data directory for each setting. Do not delete the `RULE_PROFILE` file: without it the node opens the data directory under the default rules with no error.
- Relay and mining follow the experiment. The mempool accepts new P2MR outputs and P2MR spends, checks their scripts under the experiment rules, and block templates can include them. Leaf arguments may be up to 80 bytes. In a leaf that uses the post-quantum opcodes, each signature opcode allows one argument of up to 8,000 bytes, so put large public keys in the leaf script. The mempool rejects an annex, a P2MR tree with no path node, and an unknown leaf version. Without the experiment, the mempool still rejects version 2 outputs and spends as non-standard.
- The experiment also runs post-quantum signature checks (ML-DSA-44, SLH-DSA-SHA2-128s, and round-3 Falcon-512 with padded 666-byte signatures, not FIPS 206) in P2MR leaves. These rules come from a third-party draft that is not a BIP, so a spend that uses them can be invalid on any other implementation.
- It needs a binary built with the `p2mr-pqsig` feature. Other builds refuse to start with the experiment on.
- The `RULE_PROFILE` file records `bip360-p2mr-v0.13.0-pqsig`. Earlier builds recorded `bip360-p2mr` or `bip360-p2mr-pqsig`. This build refuses both old markers, with or without the experiment. Keep your old directory unchanged. Do not edit the marker. Start the new experiment in a separate, empty directory.

```sh
./forge build --release -p bitcoin-rs --features p2mr-pqsig
./target/release/bitcoin-rs --network regtest --data-dir .bitcoin-rs-p2mr-0.13.0 --bip360-p2mr-experiment
```

## Operator migration: validation engine

- No change for `bin/bitcoin-rs` users who never set an engine: the binary's default was already kernel-free and remains `native`. Direct library users take the next bullet instead.
- `crates/consensus`, `crates/chain`, and `crates/node` library builds changed behavior. Their defaults used to compile **and implicitly select** `kernel`. They now compile nothing kernel-related and default to `native`. A library user who relied on the old kernel default must enable the `kernel` feature and select `validation_engine = "kernel"` (binary config, env, or CLI). A direct `bitcoin-rs-consensus` caller instead passes `ValidationEngine::Kernel` to the verify/parse entries described above.
- To use bitcoinkernel, do both: build with `--features kernel` and set `validation_engine = "kernel"` (TOML), `BITCOIN_RS_VALIDATION_ENGINE=kernel` (env), or `--validation-engine kernel` (CLI).
- Setting `kernel` without the feature fails at startup with the unsupported-build error above.
- Bare `bitcoin-rs` runs native. The shipped Docker image compiles kernel support (`--features kernel`) and selects `kernel` at the **config-file** layer (`/etc/bitcoin-rs/default.toml`). Bare `docker run` therefore uses the kernel at startup. `BITCOIN_RS_VALIDATION_ENGINE=native` or a config file mounted over that one still overrides it without touching CMD. A CLI override (`--validation-engine`) replaces CMD wholesale under docker semantics, where `docker run IMAGE args` runs `bitcoin-rs args`. Going that route means repeating the whole argument list (`--config --data-dir --p2p-listen` included).
- `--validation-mode fast` was removed. The supported modes are `full` and `assume-valid` (also `BITCOIN_RS_VALIDATION_MODE` or `validation_mode` in TOML). Starting in `full` mode forces a cold rebuild from block files if the stored chain has a durable attestation weaker than `Full`. This cold rebuild validates every script and requires an unpruned datadir. If your datadir was pruned, restart with `--validation-mode assume-valid` or resync.

## More

- [README.md](README.md): documentation index and release gates
- [contracts/](contracts/): normative contracts
- [../CONTRIBUTING.md](../CONTRIBUTING.md): development workflow
- [Snapshot inspector](../tools/snapshot/README.md): inspect and verify Core snapshot files without starting a node
- [Validation tooling](validation-tooling.md): evidence lanes behind the interfaces above
