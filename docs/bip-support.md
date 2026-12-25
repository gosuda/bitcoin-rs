# BIP support matrix

Capabilities in the merged default branch, grouped by area. Support describes
the implementation for the stated scope; external evidence is a separate axis.
The [adoption policy](policies/bip-adoption.md) owns promotion decisions, and the
[evidence inventory](api/ecosystem-compat.toml) owns recorded external runs.

**Support:** ✅ Implemented · ◐ Partial · 🧪 Experimental (default-off or
draft-pinned) · ☐ Planned (unmerged PR or active issue) · ❌ Unsupported (including deferral-only notes and rejected issues).

**External evidence:** ✓ Recorded run of an unmodified external consumer for
the noted scope · - No recorded external qualification for this capability.
In-tree tests and copied reference vectors never earn ✓. ✅ does not mean the
policy's `Shipped` lifecycle stage or externally verified compatibility.
Linked capability names lead to code or tests; notes link scope and evidence owners.

## Consensus, script, and mempool policy

| BIP | Capability | Support | External evidence | Notes |
| :-- | :-- | :--: | :--: | :-- |
| 9 | [Versionbits](../crates/consensus/src/bip9.rs) | ✅ | - | CSV/segwit deployment windows |
| 125 | [Replacement policy](policies/mempool-policy.md) | ◐ | - | Full-RBF; signaling reported, not admission-gating |
| 16 | [P2SH](../crates/consensus/src/verify_block.rs) | ✅ | - | Two [hash-pinned exceptions](../crates/consensus/src/primitives/network.rs) |
| 34 | [Coinbase height](../crates/consensus/src/bip34.rs) | ✅ | - | Core activation heights; BIP30 recheck limit |
| 65 | [CLTV](../crates/consensus/src/verify_block.rs) | ✅ | - | Core activation heights |
| 66 | [Strict DER](../crates/consensus/src/verify_block.rs) | ✅ | - | Core activation heights |
| 68/112/113 | [Relative locks / MTP](../crates/consensus/src/bip68.rs) | ✅ | - | [Block connection](../crates/chain/src/connect.rs); BIP9 activation |
| 94 | [Timewarp protection](../crates/chain/src/chain/header_sync.rs) | ✅ | - | Testnet4 BIP94 candidate-timestamp floor at retarget boundaries |
| 141 | [Segwit validation](../crates/consensus/tests.rs) | ✅ | - | Commitments, weight, sigops (`witness_sigop_activation::valid_witness_scripts_enforce_the_inclusive_sigop_limit`) |
| 143 | [Segwit v0 sighash](../crates/consensus/tests.rs) | ✅ | - | Reference vectors (`vectors::sighash_vectors_match_bitcoin_cache`) |
| 147 | [NULLDUMMY](../crates/consensus/src/script/eval.rs) | ✅ | - | Enforced with WITNESS flag |
| 320 | [General-purpose version bits](../crates/chain/src/chain/deployment.rs) | ❌ | - | Candidates use versionbits; no general-purpose policy |
| 325 | [Signet block solution](../crates/consensus/src/signet.rs) | ◐ | - | Default challenge only; custom challenges unsupported |
| 341 | [Taproot](../crates/consensus/src/script/taproot.rs) | ✅ | - | Height-gated; key and script paths |
| 342 | [Tapscript](../crates/consensus/src/script/eval.rs) | ✅ | - | OP_SUCCESSx; [tagged hashes](../crates/consensus/src/script/taproot.rs) |
| 360 | [P2MR script-path verifier](../crates/consensus/src/script/interpreter.rs) | 🧪 | - | Draft 0.13.0 at bitcoin/bips `c1adae92` ([vectors](../testdata/consensus/vectors/bip360-vector-provenance.md)); enforced only on regtest with `--bip360-p2mr-experiment` (default off; native engine; new data directory). The older regtest-only markers `bip360-p2mr` and `bip360-p2mr-pqsig` are obsolete. With or without the experiment, startup refuses them under both the `bitcoin` profile and the revised BIP360 profile, on every network and before storage opens, without changing `RULE_PROFILE` or allocating a process epoch. Keep the old directory unchanged for its matching build. Use a new, empty regtest directory for this experiment. Block validation checks leaves at every depth; relay and mining accept standard P2MR outputs and spends while relay policy still rejects depth-zero spends; no activation on a public network; needs a build with the `p2mr-pqsig` feature |
| Not a BIP | [Post-quantum signature opcodes in P2MR leaves](../crates/consensus/src/script/pq.rs) | 🧪 | - | Pinned to the third-party draft github.com/DarkincStudio/bitcoin-pq-softfork `486de72` ([vectors](../testdata/consensus/vectors/pq-vector-provenance.md), [policy §6](policies/bip-adoption.md#6-applied-decisions)); opcodes `0xd0`–`0xd8` check ML-DSA-44, SLH-DSA-SHA2-128s, and round-3 Falcon-512 signatures (padded 666-byte signatures, not FIPS 206) in P2MR leaves; enforced only by the BIP 360 regtest profile; only in builds with the `p2mr-pqsig` feature |
| 431 | [TRUC v3](../crates/mempool/src/truc.rs) | ✅ | - | Topology, sibling and ephemeral-spend rules |

## P2P and network

| BIP | Capability | Support | External evidence | Notes |
| :-- | :-- | :--: | :--: | :-- |
| 37 | [Bloom filters](policies/p2p-compatibility.md#5-message-surface) | ❌ | - | Commands decoded then ignored; no filter service |
| 111 | [NODE_BLOOM](../crates/p2p/src/wire.rs) | ❌ | - | Service bit not advertised |
| 130 | [Headers announcements](../crates/node/src/p2p/block_announce.rs) | ✅ | - | Up to 8 headers; [CORE-05 qualification pending](contracts/core-differential.md#core-05-proactive-block-announcements-across-a-live-reorg) |
| 133 | [Fee filter](../crates/node/src/p2p/tx_policy/relay.rs) | ✅ | - | Per-peer inventory floor; rounded local refresh |
| 144 | [Segwit relay](../crates/p2p/src/dispatch.rs) | ✅ | - | Witness block/transaction inventory preserves bytes |
| 152 | [Compact blocks](../crates/p2p/src/compact_blocks.rs) | ✅ | ✓ | Announcements are implemented (see policy §7); only the CORE-05 live-reorg qualification is pending; [Core 31.1 request/response scope](api/ecosystem-compat.toml); reconstruction counts diagnostic |
| 155 | [Address v2](../crates/p2p/src/wire.rs) | ◐ | - | Negotiation, IP receive path, and `addrv2` getaddr replies (IPv4/IPv6 rows only) |
| 157/158 | [Compact filters](../crates/index/src/index/filters.rs) | ✅ | ✓ | Optional blockfilterindex; basic active-chain filters; [Kyoto regtest scope](api/ecosystem-compat.toml) |
| 159 | [Limited-network service](../crates/node/src/state/open.rs) | ✅ | - | Pruned nodes advertise NETWORK_LIMITED + WITNESS |
| 324 | [v2 transport](../crates/p2p/src/transport.rs) | ✅ | ✓ | On by default (`--v2transport=false` opts out); [Core 31.1 interop in both directions](api/ecosystem-compat.toml) under [CORE-06](contracts/core-differential.md); [vectors](../testdata/wire/data/bip324) and [negotiation tests](../crates/p2p/src/listener.rs) |
| 330 | [Erlay](https://github.com/gosuda/bitcoin-rs/issues/1501) | ❌ | - | Explicitly deferred backlog (#1501 tracks the deferral, so the policy keeps it `Unsupported` rather than `Planned`); sendtxrcncl ignored |
| 333 | [BIP324 command aliases](../crates/p2p/src/aliases.rs) | 🧪 | - | [Pinned draft](https://github.com/bitcoin/bips/blob/fdcd8024595bc1e97db73883e716dbb91627c371/bip-0333.md); `--p2p-bip333-aliases` enables per-direction aliases on v2 only; off by default; advertisements go only to peers at protocol 70017 or higher; sending needs advertisements and `verack` from both sides, while receiving needs our advertisement and the peer's `verack`; in-tree tests only |
| 339 | [Wtxid relay](../crates/p2p/src/peer.rs) | ✅ | - | Negotiation, announcements and getdata |
| 434 | [Feature negotiation](../crates/p2p/src/feature.rs) | 🧪 | - | Draft-pinned `feature` codec and pre-`verack` negotiation at protocol 70017; BIP332 and BIP333 offers are off by default; Core 31.1 does not support BIP434 ([policy §7](policies/p2p-compatibility.md#7-deviation-ledger)) |
| 35 | [Mempool request](../crates/p2p/src/dispatch.rs) | ❌ | - | Command decoded then ignored |

## Mining

| BIP | Capability | Support | External evidence | Notes |
| :-- | :-- | :--: | :--: | :-- |
| 22 | [GetBlockTemplate](../crates/wire/tests.rs) | ✅ | - | Template contract; [mining evidence](api/ecosystem-compat.toml) in-tree only |
| 23 | [GBT extensions](../crates/node/src/mining/coordinator.rs) | ◐ | - | Proposal mode, long-poll and version bits; no submitold/workid |
| 141 | [Template witness commitment](../crates/wire/tests.rs) | ✅ | - | Coinbase commitment and rules |

## Wallet, index, and application

| BIP | Capability | Support | External evidence | Notes |
| :-- | :-- | :--: | :--: | :-- |
| 32 | [BIP32 derivation](../crates/wire/src/handlers/util.rs) | ✅ | - | Ranged descriptor addresses; no key custody |
| 173/350 | [Segwit addresses](../crates/wire/src/convert.rs) | ✅ | - | Wallet-free script address rendering |
| 380 | [Output descriptors](../crates/wire/src/handlers/util.rs) | ✅ | - | getdescriptorinfo/deriveaddresses |
| 380 | [scantxoutset public-descriptor scans](../crates/wire/src/handlers/chain.rs) | ◐ | - | Bounded public `pkh`/`wpkh`/`sh(wpkh)`/key-only `tr` scans with ranges; private keys, Taproot trees and other descriptors refused ([API-35](contracts/external-api.md#api-35-bounded-public-descriptor-utxo-scans)) |
| 389 | [Multipath descriptors](../crates/wire/src/handlers/util.rs) | ✅ | - | Multipath key expressions in getdescriptorinfo/deriveaddresses |
| 389 | [scantxoutset public multipath scans](../crates/wire/src/handlers/chain.rs) | ◐ | - | Bounded wildcard and multipath expansion with inclusive ranges ([API-35](contracts/external-api.md#api-35-bounded-public-descriptor-utxo-scans)) |
| 352 | [Silent Payments](../crates/index/src/silent_payments.rs) | 🧪 | - | Keyless codec and opt-in [tweak index](../crates/index/src/runtime.rs). Authenticated `getblocktweaks` reads one saved index row for the requested block only when the index matches the applied tip. The [BlindBit Oracle run](silent-payments.md#evidence-and-interoperability) covered REST only, not the native index, RPC or funded wallet discovery. |
| 337 | [Compressed transactions](../crates/wire/src/compressed_tx.rs) | 🧪 | - | Default-off `--compressed-transactions` extension (`compressrawtransaction`/`decompressrawtransaction`, `-32603` while disabled); no consensus, relay, or mempool surface. Reference readings recorded in the codec docs: carry-aware Core VARINT over the 7-bit prose (`a608` = 5000). The six-bit input metadata carries the public-key-hash bit the prose table omits. Compressed signatures cover only P2TR key-path/P2PKH/P2WPKH/P2SH-P2WPKH with the uncompressed VARINT scriptSig/witness envelope for everything else. Minimum height follows the reference `locktime - 1` / `coin.height - 1` rule with the `u32::MAX` sentinel encoded as zero. A compressed outpoint is emitted only for a prevout with a confirmed height and a resolvable flat output index. Otherwise the raw outpoint is emitted with one `UTXO(i): <reason>` warning, and no outpoint is ever fabricated |

## Out of scope by policy

The [wallet-only class](policies/bip-adoption.md#1-classification) excludes
wallet secrets and per-user wallet state. Hosted remote scanners are part of
the WIP BIP352 index-server design, not BIP380 (descriptors/checksums).
PSBT signing roles beyond key-free combine/finalize helpers (BIP174)
require a policy change before becoming node features. The same applies to
sidechains handled by the separate enforcer (BIP300/301) and mnemonic/seed
handling (BIP39).

## Update checklist

1. Check support against the merged default branch, not an unmerged PR head.
2. Link current code/tests and keep notes to scope, limitations or pending work.
3. Keep planned and experimental work distinct from implemented support; the
   adoption policy separately governs promotion to `Shipped`.
4. Set ✓ only for the exact scope of a recorded external-consumer run in the
   evidence inventory ([ECO-08/09](contracts/ecosystem-compatibility.md)).
5. Update this page with capability changes. Do not add a registry, CI gate or
   an "X% of all BIPs" metric.
