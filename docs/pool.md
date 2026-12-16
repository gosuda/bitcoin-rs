# Native pool operation

The node builds mining candidates in process. Both Stratum modes are off by default. Choose one mode according to who receives the block reward:

- **Solo SV1** (`--pool-solo ADDRESS`): the coinbase pays one address that you choose. Worker names do not select a payee.
- **PPLNS** (`--pool`): a ledger allocates rewards by accepted work. An external signer funds and signs payouts. This mode supports SV1 and SV2.

Production deployment and existing-data cutover are not authorized. Backend verification MUST use disposable stores, including old-schema fixtures. Existing operator databases MUST remain untouched. See the [pool contract](contracts/pool.md) for the financial and lifecycle requirements.

## Prerequisites

Both modes require a binary with the `pool` feature, an explicit listener, and an exact share difficulty. SV2 also requires `pool-sv2`. Build features do not start listeners. Without `--pool` or `--pool-solo`, the node rejects listener and pool policy settings. Keep management RPC on the authenticated management listener. Access to a mining listener does not grant management access.

## Run a solo SV1 listener

Use an address you control on the selected network. The node accepts a P2PKH, P2SH, or witness address, not a raw script. An address check does not prove that you can spend the reward. If you also set `--mining-payout-address`, it must encode the same script.

For regtest, set `DATA` to the node data directory and `SOLO_ADDRESS` to your regtest address:

```sh
bitcoin-rs --network regtest --data-dir "$DATA" \
  --pool-solo "$SOLO_ADDRESS" \
  --pool-v1-bind 127.0.0.1:3333 --pool-share-difficulty 1
```

Connect the miner to `127.0.0.1:3333` with a login such as `miner` or `miner.rig1`. Use ASCII letters, digits, `_`, or `-` in each nonempty part. Only one dot is allowed. The solo listener ignores the password and requires no account registration. Restrict access to miners you trust.

The coinbase pays the full subsidy and transaction fees to `SOLO_ADDRESS`, regardless of which worker solves the block. A zero-value witness commitment does not split the reward. Normal coinbase maturity and chain reorganizations still apply. A share acknowledgement does not create a balance or entitle a worker to payment.

Solo mode opens no pool ledger. It creates no rounds, balances, or payout batches. The accounting RPCs are disabled, including `getpoolinfo` and `getpoolbalances`. After a restart, miners must reconnect and request fresh work. Sessions, jobs, and duplicate tracking do not survive a restart. The node retains its normal chain data.

Do not combine `--pool-solo` with `--pool` or any [PPLNS-only option](#pplns-only-options). Startup rejects these combinations even when a setting comes from another source or equals its default. For example, remove `pool = false` from TOML and unset `BITCOIN_RS_POOL_FEE_BPS` even if its value is `0`.

## Configure the candidate

For PPLNS, choose the reward destination with the external signer. Supply its exact scriptPubKey in hexadecimal with `--pool-reward-script`. If you also supply `--mining-payout-address`, its script must match. A reward script with no address form needs no address option. The ledger recognizes only observed coinbase outputs that match this script. Operators MUST NOT copy a test script or someone else's address into a funded configuration.

The PPLNS signer controls payout funding and signing. The node has no wallet custody. Payout confirmation requires transaction-index observations (`--txindex`). Confirmed conflicting-spend observation requires the script index (`--scriptindex=full`). The node checks index hints against canonical block bodies. Retain the required bodies.

The [option declarations](../crates/node/src/options.rs) use flat TOML keys. For environment variables, prefix the uppercase key with `BITCOIN_RS_`, for example `BITCOIN_RS_POOL_SOLO`. There are no pool-specific `bitcoin.conf` aliases. See [configuration resolution](../crates/node/src/config.rs).

### Mode and shared options

| Option / TOML key | Type and default | Requirement |
| --- | --- | --- |
| `--pool` / `pool` | Boolean; `false` | Enables PPLNS. |
| `--pool-solo` / `pool_solo` | Bitcoin address; unset | Enables solo SV1 without `--pool`. |
| `--pool-v1-bind` / `pool_v1_bind` | Socket address; unset | SV1 listener address, for example `127.0.0.1:3333`. Required for solo. For SV2-only PPLNS, omit this option and use `--pool-sv2-bind` instead. |
| `--pool-allow-non-loopback` / `pool_allow_non_loopback` | Boolean; `false` | Explicit permission for non-loopback mining binds. |
| `--pool-share-difficulty` / `pool_share_difficulty` | Exact plain-decimal string; required | Initial share difficulty. |
| `--pool-max-connections` / `pool_max_connections` | Positive `u32`; `128` | Aggregate live connection limit across SV1 and SV2. |
| `--pool-max-connections-per-ip` / `pool_max_connections_per_ip` | Positive `u32`; `8` | Aggregate per-IP limit across both protocols; cannot exceed the total. |

### PPLNS-only options

| Option / TOML key | Type and default | Requirement |
| --- | --- | --- |
| `--pool-datadir` / `pool_datadir` | Path; required | Dedicated ledger directory. The service locks it and opens its selected storage backend under `ledger/`. |
| `--pool-sv2-bind` / `pool_sv2_bind` | Socket address; unset | Explicit SV2 address, for example `127.0.0.1:3336`; requires the authority-key path. |
| `--pool-sv2-authority-key` / `pool_sv2_authority_key` | Path; unset | Required exactly when an SV2 bind is configured. See key requirements below. |
| `--pool-window-work` / `pool_window_work` | Positive `u64`; required | PPLNS window in accepted-share work units, not a share count. |
| `--pool-reward-script` / `pool_reward_script` | Hexadecimal scriptPubKey; required | Nonempty, at most 10,000 bytes, minimally encoded, and not beginning with `OP_RETURN`. These checks do not prove the operator owns the destination. |
| `--pool-fee-bps` / `pool_fee_bps` | `u16`; `0` | Pool fee, from 0 through 10,000 basis points. |
| `--pool-maturity` / `pool_maturity` | `u32`; `100` | Coinbase confirmation threshold; MUST be at least 100. |
| `--pool-payout-confirmations` / `pool_payout_confirmations` | Positive `u32`; `6` | Confirmation threshold for a payout batch. |
| `--pool-reorg-watch-depth` / `pool_reorg_watch_depth` | `u32`; `1000` | MUST cover maturity, payout confirmations, and the fixed six-confirmation abandon depth. |
| `--pool-min-payout-sat` / `pool_min_payout_sat` | `u64`; `546` | Between 546 and 2,100,000,000,000,000 satoshis. |
| `--pool-max-payout-outputs` / `pool_max_payout_outputs` | `u32`; `2500` | Between 1 and 2500 outputs. |

### Listener and difficulty limits

Write difficulty with an ASCII-digit integer part and, if needed, a decimal point and fractional digits, such as `16384` or `0.001`. There MUST be at most 19 digits in total. Signs, exponent notation, a missing integer part, and zero are rejected. The target conversion uses integer-ratio arithmetic; see `ShareTarget::from_pool_difficulty_decimal` in [`job.rs`](../crates/wire/src/mining/pool/job.rs).

For both solo and PPLNS, SV1 uses `--pool-share-difficulty` as the initial value and minimum for each session. The maximum is 1,024 times that value, rounded down to fit 19 digits and capped at `9999999999999999999`. For example, `1` allows difficulties from `1` through `1024`. SV2 uses the configured value for its initial target, not this SV1 adjustment policy.

SV1 checks the share rate on new jobs. Automatic adjustments are at least 60 seconds apart. Above eight accepted shares per minute, it doubles the difficulty. Below four, it halves the difficulty. Both changes stay within the session limits.

A miner can use `mining.suggest_difficulty` to request a difficulty within the session limits for the next job. The server rejects out-of-range suggestions. When difficulty changes, it sends `mining.set_difficulty` before the new `mining.notify`. The target on an issued job does not change. For 10 seconds, work in flight at the previous difficulty can use the easier target. A clean-jobs notification still invalidates earlier work.

At least one protocol bind MUST be present. Ports MUST be nonzero, and the two bind addresses MUST differ. Non-loopback binds require explicit permission even when the address is a wildcard. Operators SHOULD keep candidate listeners on loopback.

PPLNS stores the accounting policy when it creates the ledger and checks it on reopen. Changing the PPLNS window, fee, reward script, maturity, confirmation depths, or other immutable ledger policy is not a configuration-only migration. Operators MUST preserve the existing ledger. They MUST NOT delete it to bypass a policy mismatch.

### Connection limits

Both protocols count against the same total and per-IP limits. These limits count sockets, not worker threads. Each SV1 worker has a 2 MiB stack by default.

If you embed the SV1 server, the shared observer runs synchronously on the calling thread. The socket reactor reports accepted and refused connections and session ends. Protocol workers report subscriptions and shares. Callbacks can overlap and MUST NOT block or wait for a session. The node sets no observer. `Server::shutdown` closes sessions without waiting for a stalled host account resolver. Outstanding resolver calls can outlive the server. `Server::shutdown_until` waits for both the reactor and resolver threads until the deadline. You can retry it after a timeout.

The SV2 listener sends admitted sockets to two shared workers. Each worker can queue 32 new sockets. Queued sockets still count against the limits. If both queues are full, the listener drops new connections. Each connection has an 8 KiB frame payload limit and a 1 MiB limit on the transport's encrypted output queue.

## Protect the SV2 authority key

The SV2 Noise authority authenticates the mining service. It is not a Bitcoin payout key. Use a matching BIP340 keypair and distribute the public key through the miners' trust configuration. The file MUST contain two fields separated by ASCII whitespace: the 64-digit hexadecimal x-only public key, then the 64-digit hexadecimal secret key. The loader rejects extra fields and files larger than 256 bytes.

The loader checks the opened file before reading it. Protect the containing directory from modification by other users. A check of the final path component does not establish trust in parent directories.

- On Unix, use a regular file with mode exactly `0600`, without special permission bits. The loader uses `RDONLY | CLOEXEC | NOFOLLOW | NONBLOCK` and rejects a final symlink, FIFO, directory, or insecure mode.
- On Windows, the node process user must own the regular disk file. Its protected discretionary access control list (DACL) must contain exactly one explicit allow entry for that user. Grant exactly `FILE_GENERIC_READ | FILE_GENERIC_WRITE`. Do not use a reparse point as the final path component.
- Other platforms do not support secure authority-file loading.

The input buffer, decoded secret, and stored authority secret use `Zeroizing`. The authority object's debug output redacts the secret. Parse errors do not include file contents. These protections cover the owned buffers in this implementation. They do not cover every internal copy in a cryptographic dependency or operating-system memory. See [`authority.rs`](../crates/node/src/pool/authority.rs) and [`AuthorityKeypair`](../crates/wire/src/mining/pool/stratum/sv2/authority_keypair.rs).

The manual [Windows authority check](../.github/workflows/windows-authority-manual.yml) runs the loader's DACL and symlink tests on Windows Server 2025. It compiles the production sources without the database backends. It requires permission to create symlinks and fails if either test does not run.

## Register miners and inspect accounting
Use the authenticated management JSON-RPC listener. The dispatcher and its shipped-method inventory include pool methods only when the `pool` feature is compiled. The `pool-sv2` feature also enables `pool`. With the feature compiled, these methods require PPLNS. In solo mode or with both modes off, they report `MethodDisabled`. Parameters are positional arrays.

| Method | Parameters | Result or effect |
| --- | --- | --- |
| `registerpoolaccount` | `[account, script_hex]` | Registers the numeric account's payout script. This is required before miner admission. |
| `getpoolinfo` | `[]` | PPLNS configuration, share count, and the last 20 audit records. |
| `getpoolbalances` | `[account]` | Available, reserved, paid, and deficit balances in satoshis, plus the payout script. |
| `getpoolrounds` | `[first_round, count]` | Round states and rewards; first round MUST be positive. Count defaults to 100 and is at most 1000. |
| `preparepayoutbatch` | `[idempotency_key_hex, min_payout_sat, max_outputs]` | Reserves eligible balances and returns `batch` and hexadecimal BRPR `request`, or `null` if no batch qualifies. The key MUST encode exactly 32 bytes. |
| `getpayoutrequest` | `[batch_id_hex]` | Returns the canonical BRPR request for a reservation-holding batch. |
| `recordpayoutreceipt` | `[receipt_hex]` | Validates and records a BRPT receipt. It does not broadcast the transaction. |
| `getpayoutbatch` | `[batch_id_hex]` | Returns the batch state, or `null` for an unknown batch. |
| `cancelpayoutbatch` | `[batch_id_hex, basis]` | Cancels a prepared batch with explicit basis `never_handed_to_signer` or `signer_revoked`. |

PPLNS miner logins are decimal account IDs, optionally followed by one nonempty worker suffix, such as `7.rig1`. Additional dots are rejected. A registered payout script is the admission prerequisite; a worker login is not proof of control of that script. Operators MUST restrict management access and register scripts only through their own account-authorization process. RPC ownership: [`handlers/pool.rs`](../crates/wire/src/handlers/pool.rs). Admission and shared durable accounting: [`pool/ledger.rs`](../crates/node/src/pool/ledger.rs).
## Complete a payout outside the node
1. Inspect balances and prepare a batch with a retained idempotency key. The requested minimum MUST be no lower than the configured minimum; the requested output count MUST be no higher than the configured cap.
2. Transfer the returned BRPR bytes to the external signer. BRPR version 1 contains the batch ID and exact account, amount, and script outputs, followed by allowed change scripts. The node's configured ledger authorizes no change scripts, so its receipts MUST NOT add a change output.
3. Have the signer fund and sign the transaction, then return a BRPT version 1 receipt containing the batch ID, claimed txid, and raw transaction. The signer remains responsible for funding, signatures, input ownership, and fee policy.
4. Submit the receipt with `recordpayoutreceipt`. The ledger recomputes the txid and checks the exact output multiset. Recording is not signature verification, broadcast, or payment confirmation.
5. Broadcast through the external transaction-submission workflow and observe `getpayoutbatch`. Node reconciliation advances a recorded transaction from observed mempool or chain state and confirms payment only at the configured active-chain depth. Without transaction-index or spend-index observations, some historical payout or conflict evidence is unavailable; operators MUST NOT interpret missing evidence as proof that a signed transaction cannot confirm.
Both wire formats use strict versioned codecs with big-endian metadata fields. Reservations survive signing errors and rejected receipts. A timeout or a transaction disappearing from the mempool is not safe cancellation evidence. Operators MUST NOT assert `signer_revoked` unless the external signer has actually revoked the prepared request; the node cannot establish that external fact.
## Understand rewards, reorgs, and pressure
PPLNS fixes each found block's work window at its solving share. A submission receipt, a new job parent, or a reported height does not establish reward eligibility. The ledger first observes the exact block hash on the active chain. It then verifies the coinbase claim and computes rewards from outputs matching the reward script. Confirmations are `tip_height - block_height + 1`. Only matured allocations become available for payout. Within the configured reorg-watch horizon, displacement of a matured block reverses its allocations. Available funds are removed first. Amounts already reserved or paid create a deficit that future credits offset. A lower or equal replacement tip does not hide displacement because canonicality is hash-based. Unknown membership is not positive canonicality evidence. Monitoring is bounded by the configured watch depth. This is not an indefinite deep-reorg guarantee.

[POOL-03](contracts/pool.md#pool-03-shared-admission-and-bounded-deferred-work) specifies connection and queue limits. [POOL-05](contracts/pool.md#pool-05-one-mining-owner-and-acknowledgement-boundaries) specifies when the node can acknowledge a share.

Queue limits do not bound total process memory. A queue-pressure rejection is not an accepted share. In PPLNS mode, success requires a durable accounting outcome. A crash before acknowledgement can lose queued work. Operators MUST NOT equate queued work with committed accounting.

Once the node accepts a found block, the current job is retired at once. New and different shares on the old job are refused as stale (SV1 error 21, SV2 `stale-share`). Resending the exact accepted share reports a duplicate (SV1 error 22, SV2 `duplicate-share`) without extra credit. The node treats `inconclusive-not-best-prevblk` as a nonfatal stale share. In PPLNS mode, it records the block before it replies. Other node rejections are never answered as stale. The [pool contract](contracts/pool.md) states the authoritative rule.
## Evidence and operational limits

Protocol implementation tests establish no interoperability with a particular miner or proxy, and none is claimed. The [pool contract](contracts/pool.md) owns supported roles, refusal behavior, and evidence limitations; current execution results belong to CI or the PR. Keep existing operator databases unchanged; deployment or existing-data cutover requires separate approval.
