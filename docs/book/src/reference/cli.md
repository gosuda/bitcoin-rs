# Command-line flags

The tables below list command-line flags accepted by `bitcoin-rs`, with the value each takes, its default, and a short purpose note. Defaults are the values the binary materializes when a flag is absent; network-dependent defaults name the network.

Boolean flags come in two forms. Some require an explicit true or false value. Others may be bare, which means `true`, or take `true` or `false`.

## Process and configuration files

| Flag | Value | Default | Purpose |
| --- | --- | --- | --- |
| `--config` | TOML path | unset | Reads a strict TOML layer first; unknown keys are refused. |
| `--bitcoin-conf` | path | unset | Reads Core-style `key=value` lines after the TOML layer; the network section is selected by the network resolved from the TOML, environment, and CLI layers. |
| `--corpus` | path | unset | Replays a Core-framed corpus archive offline; requires `--manifest` and `--state`. |
| `--manifest` | path | unset | Pins the corpus archive and stop height. |
| `--state` | directory | unset | Holds certification state for the offline import. |
| `--version` | none | none | Prints `bitcoin-rs daemon version <version>` and exits 0 before any config or data-directory work. |
| `-h`, `--help` | none | none | Prints the flag list and exits. |

## Network and data

| Flag | Value | Default | Purpose |
| --- | --- | --- | --- |
| `--network` | `mainnet`, `main`, `bitcoin`, `testnet3`, `test`, `testnet`, `testnet4`, `signet`, `regtest`, `drynet4` | `mainnet` | Selects chain parameters, default ports, and magic. |
| `--data-dir` | path | `.bitcoin-rs` | Holds chainstate, indexes, cookie, and mempool snapshot. |
| `--persist-mempool` | `true` or `false` | `true` | Saves the pool on clean shutdown and restores it at startup. |
| `--mempool-snapshot-max-mb` | MiB | `64` | Caps the snapshot file and restore work. |
| `--mempool-snapshot-restore-timeout-secs` | seconds | `max(60, max-mb)` | Deadline for restoring and revalidating the snapshot. |

Set `--minrelaytxfee`, `--incrementalrelayfee`, and `--dustrelayfee` in BTC/kvB. If you omit the minimum relay fee, the node uses the higher of its default and the incremental relay fee.

`--maxmempool` limits memory in decimal MB. `--limitclustercount` caps transactions per cluster and `--limitclustersize` caps cluster size in kvB. `--datacarrier` controls data outputs and `--datacarriersize` limits their total script bytes. `--permitbaremultisig` controls bare multisig outputs.

## Storage

| Flag | Value | Default | Purpose |
| --- | --- | --- | --- |
| `--storage-backend` | `rocksdb`, `surrealkv`, `mdbx` | `rocksdb` | Selects the storage backend: `rocksdb` (default, always compiled), `surrealkv` (build with dependency-qualified Cargo feature `bitcoin-rs-node/surrealkv`), and `mdbx` (build with dependency-qualified Cargo feature `bitcoin-rs-node/mdbx`). The binary exposes no bare forwarding features for these optional engines. Reopening a data directory created by a different engine refuses startup with `<namespace> was created by <found>; start with --storage-backend <found> or convert with bitcoin-rs-storage-convert`. `fjall` and `redb` fail with `unsupported storage backend <value>`. |
| `--dbcache-mb` | MiB | `450` | Splits the storage cache between chainstate and index storage. |
| `--prune-target-mb` | MiB | `0` | Prunes block history to the target; `0` keeps everything. Indexes refuse pruning. |

## Peer-to-peer and privacy

| Flag | Value | Default | Purpose |
| --- | --- | --- | --- |
| `--uacomment` | text | empty | Adds a comment to the advertised subversion as `/bitcoin-rs:<version>(<comment>; ...)/`; unsafe characters or a composed subversion over 256 bytes fail startup. |
| `--p2p-magic` | 8 hex digits | network magic | Overrides the wire magic; allowed only on mainnet with `--connect` and DNS seeds off. |
| `--p2p-listen` | `IP:PORT[=onion]` | `0.0.0.0:<p2p port>` | Sets inbound P2P sockets. Repeat the flag or separate ordinary addresses with commas. |
| `--dns-seeds-enabled` | `true` or `false` | `true` | Resolves DNS seeds; `drynet4` starts false. |
| `--asmap` | path | unset | Loads an AS map for address bucketing. |
| `--p2p-noban` | subnet[,subnet] | empty | Exempts subnets from banning. |
| `--connect` | `host:port[,host:port]` | empty | Adds explicit outbound peers; `drynet4` has one default. |
| `--proxy` | socket address | unset | Routes IPv4 and IPv6 peers through a SOCKS proxy. |
| `--onion-proxy` | socket address | unset | Routes onion peers through a separate proxy. |
| `--i2p-sam` | socket address | unset | Connects to an I2P SAM bridge. |
| `--tor-control` | socket address | unset | Sets the Tor control endpoint. |
| `--tor-cookie` | path | unset | Sets the Tor control cookie file. |
| `--i2p-accept` | `[bool]` | `false` | Accepts inbound I2P connections; needs `--i2p-sam`. |
| `--proxy-randomize-credentials` | `[bool]` | `true` | Randomizes proxy credentials per connection. |
| `--overlay-port` | port | network P2P port | Advertises the shared Bitcoin service port. |
| `--onlynet` | `ipv4,ipv6,onion,i2p` | empty (all) | Restricts outbound peers to the named networks. |
| `--fast-sync` | `[bool]` | `false` | Enables the fast-sync path. |
| `--v2transport` | `[bool]` | `true` | Negotiates BIP324 v2 transport; `--v2transport=false` keeps v1. Alias: `--v2-transport`. |
| `--v2only` | `[bool]` | `false` | Requires encrypted BIP324 transport for inbound and outbound peers, with no v1 fallback. Incompatible with `--v2transport=false`. |
| `--blocksonly` | `[bool]` | `false` | Disables transaction relay and requests full blocks. Peers can still request compact blocks. |
| `--p2p-package-relay` | `[bool]` | `false` | Offers package relay. |
| `--p2p-bip333-aliases` | `[bool]` | `false` | Enables experimental BIP333 message aliases on encrypted v2 connections only. |
| `--p2p-stale-tip-relay` | `[bool]` | `false` | Offers stale-tip relay. |
| `--p2p-stale-tip-prefers-blocks` | `[bool]` | `false` | Prefers block announcements for stale tips; requires stale-tip relay. |

For a Tor onion service that you manage separately, use `--p2p-listen=127.0.0.1:8334=onion` or the Core spelling `-bind=127.0.0.1:8334=onion`. Forward the service to that socket. The node treats connections on it as inbound onion connections. It does not start Tor or change outbound routing.

Use one loopback socket with a nonzero port. Do not combine it with another P2P listener, `--tor-control`, or a proxy or SAM bridge on the same socket. If you set `--onlynet`, include `onion`. The existing outbound proxy and DNS restrictions still apply.

## RPC, public listener, and features

| Flag | Value | Default | Purpose |
| --- | --- | --- | --- |
| `--rpc-bind` | socket address (repeatable) | `127.0.0.1:<rpc port>` | Serves authenticated JSON-RPC, `GET /healthz`, and `GET /readyz` on each address. |
| `--public-bind` | socket address | unset | Moves enabled REST and Esplora routes off all RPC sockets onto one separate listener. |
| `--esplora-enabled` | `[bool]` | `true` | Serves Esplora `/api` and `/esplora` routes. `false` answers 404. |
| `--esplora-broadcast-enabled` | `[bool]` | `true` | Serves Esplora broadcast `POST /api/tx`. `false` answers 404. |
| `--public-allowed-hosts` | list | empty | Allows only these `Host` values on shared and public listeners. Empty allows all. |
| `--public-allowed-origins` | list | empty | Echoes only these `Origin` values in CORS. Empty emits `*`. |
| `--rpc-max-connections` | count | `128` | Caps connections on each RPC listener separately. |
| `--public-max-connections` | count | `128` | Caps public listener connections. |
| `--esplora-max-queries` | count | `2` | Caps concurrent expensive Esplora reads. |
| `--rest` | `true` or `false` | `false` | Enables unauthenticated `/rest/*` routes. |
| `--rpc-user` | text | unset | Sets the basic-auth user; pairs with `--rpc-password`. |
| `--rpc-password` | text | unset | Sets the basic-auth password; the legacy default `bitcoin-rs` is refused. |
| `--rpc-cookie` | path | unset | Reads basic-auth credentials from a `user:password` file. |
| `--silent-payments` | `[bool]` | `false` | Enables the experimental BIP352 `getblocktweaks` extension when compiled. |
| `--deprecatedrpc` | `bip125` | unset | Enables the deprecated `replaceable` argument of `createrawtransaction`; also accepts `-deprecatedrpc=bip125`. |
| `--compressed-transactions` | `[bool]` | `false` | Enables the BIP337 compress and decompress RPCs. |

Repeat `--rpc-bind` or separate addresses with commas. For example, `--rpc-bind 127.0.0.1:18443 --rpc-bind '[::1]:18443'` listens on both loopback addresses. The list replaces the default and any file or environment list. On the same fixed port, the node rejects duplicate addresses and wildcard overlaps across `--rpc-bind` and `--public-bind`. For this check, `[::]` covers both IP families, `0.0.0.0` covers only IPv4, and IPv4-mapped IPv6 addresses count as IPv4. Each `:0` requests a separate port.

If any RPC address is outside loopback, supply `--rpc-password` or `--rpc-cookie`. All RPC listeners use the same credentials. Without `--public-bind`, every RPC address also exposes the enabled REST and Esplora routes without authentication.

## Indexes

| Flag | Value | Default | Purpose |
| --- | --- | --- | --- |
| `--scripthash-limit` | count | `25000` | Caps candidate positions scanned per script query. |
| `--txindex` | `true` or `false` | `false` | Enables transaction-id lookup and the Core `txindex` row. |
| `--blockfilterindex` | `[bool]` | `false` | Enables basic BIP158 compact filters. |
| `--scriptindex` | `utxo`, `full`, or bool | disabled | Enables live script queries; `full` adds history. Alias: `--script-index`. Bare means `full`. |
| `--index-bundle-import` | directory | unset | Imports a transaction-lookup bundle once; requires `--txindex`. |
| `--index-bundle-export` | directory | unset | Exports a transaction-lookup bundle once; requires `--txindex`. |

## Observability and validation

| Flag | Value | Default | Purpose |
| --- | --- | --- | --- |
| `--log-level` | level | `info` | Sets the log filter from a level or comma-separated `target=level` pairs. A bare target name is rejected; append `=trace` to trace one target. |
| `--metrics-bind` | socket address | unset | Exposes the metrics listener. |
| `--assume-valid-height` | height | `938343` on mainnet, `0` elsewhere | Allows script checks to be skipped at or below the trusted anchor on its chain. Only the network anchor height is accepted; any other nonzero height fails startup, and any explicit height fails with --validation-mode full. Omit the option in full mode; it resolves to `0`. |
| `--validation-mode` | `full`, `assume-valid` | `assume-valid` | Chooses full or assume-valid validation. |
| `--validation-engine` | `native`, `kernel` | `native` | Selects the engine; `kernel` needs a build with the `kernel` feature, and the default binary is kernel-free. |
| `--bip360-p2mr-experiment` | bare, `true`, or `false` | `false` | Enforces the proposed BIP360 P2MR rule and draft post-quantum signature checks on regtest only; needs the native engine, a build with the `p2mr-pqsig` feature, and a new data directory. |

## Mining

| Flag | Value | Default | Purpose |
| --- | --- | --- | --- |
| `--mining-payout-address` | address | unset | Optional with `--pool`; when present its scriptPubKey MUST equal `--pool-reward-script`, and startup refuses a mismatch. A reward script with no address form runs without this option. With `--pool-solo`, it must encode the same script as the solo address. RPC generation takes its address from the call. |
| `--block-reserved-weight` | weight units | `8000` | Reserves template weight for the header, transaction count, and external coinbase. Clamped to 2,000 through 4,000,000 WU. |

## Native pool

Both modes require a build with the `pool` feature. For solo mining, supply `--pool-solo`, `--pool-v1-bind` with a nonzero port, and `--pool-share-difficulty`.

The only other pool options allowed in solo mode are `--pool-allow-non-loopback`, `--pool-max-connections`, and `--pool-max-connections-per-ip`. Omit `--pool` entirely, including `--pool=false`. Stratum V2 and PPLNS settings prevent solo startup even when they come from a file or the environment.

| Flag | Value | Default | Purpose |
| --- | --- | --- | --- |
| `--pool` | `[bool]` | `false` | Enables the shared PPLNS pool. |
| `--pool-solo` | address | unset | Starts standalone Stratum V1 without a ledger. The full block subsidy and fees go to this address on the selected network. |
| `--pool-datadir` | path | required for PPLNS | Sets the dedicated ledger directory. |
| `--pool-v1-bind` | socket address | required for solo, otherwise unset | Sets the Stratum V1 mining listener. |
| `--pool-sv2-bind` | socket address | unset | Stratum V2 mining listener; pairs with the authority key. |
| `--pool-sv2-authority-key` | path | unset | BIP340 authority keypair for SV2 Noise. |
| `--pool-allow-non-loopback` | `[bool]` | `false` | Permits a non-loopback mining bind. |
| `--pool-max-connections` | count | `128` | Caps live SV1 plus SV2 connections. |
| `--pool-max-connections-per-ip` | count | `8` | Caps live connections per IP. |
| `--pool-share-difficulty` | decimal string | required | Sets the share difficulty. Stratum V1 uses it as the starting difficulty. |
| `--pool-window-work` | work units | required for PPLNS | Sets the PPLNS window in accepted-share work. |
| `--pool-fee-bps` | basis points | `0` | Takes a pool fee of at most 10,000 basis points. |
| `--pool-reward-script` | scriptPubKey hex | required for PPLNS | Sets the only coinbase script the ledger credits. |
| `--pool-maturity` | count | `100` | Sets the coinbase maturity threshold, at least 100. |
| `--pool-payout-confirmations` | count | `6` | Sets the confirmation depth for a payout batch. |
| `--pool-reorg-watch-depth` | count | `1000` | Sets the reorg watch horizon. |
| `--pool-min-payout-sat` | satoshis | `546` | Sets the minimum payout batch value. |
| `--pool-max-payout-outputs` | count | `2500` | Caps outputs in one payout batch. |

## Not on the command line

One configuration surface has no CLI flag:

- `notifications` is a TOML table holding ZeroMQ endpoints. See [ZeroMQ notifications](../use/zmq.md).

See [Configuration keys](config-keys.md) for file and environment settings. For the flags available in your build, run `bitcoin-rs --help`.
