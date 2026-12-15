# Crate map

The workspace has five layers. A crate may depend only on a crate in a lower layer, on another Layer 4 crate, or (below Layer 4) on the sole permitted same-layer edge, `index -> chain`; the `g17_dependency_direction` gate fails the build on an upward edge, a disallowed edge, or a cycle (`ARCH-01`, [architecture contract](https://github.com/gosuda/bitcoin-rs/blob/main/docs/contracts/architecture.md#arch-01-five-layer-one-way-dependency-direction)).

The dependency column is the normal (non-dev) edge set from `cargo metadata --no-deps`. Layer numbers come from the `approved_layer` table in the gate, which mirrors the contract's layer model.

```text
4  compose   bitcoin-rs, bitcoin-rs-node, e2e, snapshot,
             storage-footprint, contract-index, p2pk-scan, exposure-census,
             storage-convert, divergence-monitor
3  surface   bitcoin-rs-wire
2  services  chain, p2p, mempool, index
1  storage   bitcoin-rs-storage
0  core      consensus
```

Dependencies point down. No crate may depend on a crate in a higher layer, and a cycle fails the gate even inside one layer.

Layer 0 holds protocol types and validation with no storage, network, or filesystem I/O. Layer 1 is the only place an engine driver exists; everything above it reads and writes through `KvStore`. Layer 2 holds domain state and services, with `bitcoin-rs-chain` as the authoritative applied-chain owner. Layer 3 is the external protocol surface, and it reaches state only through capabilities passed in by the node. Layer 4 assembles the runtime or ships offline tooling; no other crate may depend on it.

On the resolved graph, the gate checks that no edge points upward, that below Layer 4 the only same-layer edge is `index -> chain`, that forbidden cross-crate edges (such as `p2p -> storage`, `mempool -> storage`, and `e2e -> wire`) are absent, and that no cycle exists even inside one layer. `ARCH-06` requires a gate-table update, a contract update, and a passing `g17_dependency_direction` run for any new crate or edge.

| Crate | Layer | Job | Depends on |
| --- | --- | --- | --- |
| [`bitcoin-rs-consensus`](https://github.com/gosuda/bitcoin-rs/blob/main/crates/consensus/README.md) | 0 | Fixed-layout primitives, script interpreter, and consensus rule checks; native engine plus optional bitcoinkernel | none |
| [`bitcoin-rs-storage`](https://github.com/gosuda/bitcoin-rs/blob/main/crates/storage/README.md) | 1 | `KvStore` facade, RocksDB backend, UTXO storage, block bodies, durable head, snapshots, checkpoints | consensus |
| [`bitcoin-rs-chain`](https://github.com/gosuda/bitcoin-rs/tree/main/crates/chain) | 2 | Authoritative applied-chain mutation, block tree, recovery, branch switching, checkpoint publication | consensus, storage |
| [`bitcoin-rs-index`](https://github.com/gosuda/bitcoin-rs/blob/main/crates/index/README.md) | 2 | Confirmed transaction index, script history and live views, compact filters, prefix queries | consensus, chain, storage |
| [`bitcoin-rs-mempool`](https://github.com/gosuda/bitcoin-rs/blob/main/crates/mempool/README.md) | 2 | Unconfirmed pool, cluster and replacement policy, packages, orphan parking, fee estimator | consensus |
| [`bitcoin-rs-p2p`](https://github.com/gosuda/bitcoin-rs/blob/main/crates/p2p/README.md) | 2 | Wire codec, handshake, transport, listeners, addresses, compact block decode | consensus |
| [`bitcoin-rs-wire`](https://github.com/gosuda/bitcoin-rs/blob/main/crates/wire/README.md) | 3 | Core-compatible JSON-RPC, REST, Esplora, ZeroMQ, Stratum mining and pool surface | consensus, chain, mempool, index, storage, p2p |
| [`bitcoin-rs-node`](https://github.com/gosuda/bitcoin-rs/blob/main/crates/node/README.md) | 4 | Composition, lifecycle, configuration resolution, mining coordination, pool ledger, typed embedding surface | every service crate |
| [`bitcoin-rs`](https://github.com/gosuda/bitcoin-rs/tree/main/bin/bitcoin-rs) | 4 | The daemon binary: option table, signal bridging, process entry | consensus, chain, node, storage, p2p |
| [`bitcoin-rs-e2e`](https://github.com/gosuda/bitcoin-rs/tree/main/e2e) | 4 | Process-level end-to-end tests over public surfaces | consensus |
| [`bitcoin-rs-snapshot`](https://github.com/gosuda/bitcoin-rs/tree/main/tools/snapshot) | 4 | Offline inspection and pinned-state verification of Core snapshots | consensus, storage |
| [`bitcoin-rs-storage-footprint`](https://github.com/gosuda/bitcoin-rs/tree/main/tools/storage-footprint) | 4 | Offline Linux filesystem allocation snapshot for benchmark evidence | none |
| [`contract-index`](https://github.com/gosuda/bitcoin-rs/tree/main/tools/contract-index) | 4 | Generates and checks the contract evidence index from clause tags | none |
| [`bitcoin-rs-p2pk-scan`](https://github.com/gosuda/bitcoin-rs/tree/main/tools/p2pk-scan) | 4 | Read-only listing of unspent pay-to-pubkey outputs from a raw block file | consensus, storage |
| [`bitcoin-rs-exposure-census`](https://github.com/gosuda/bitcoin-rs/tree/main/tools/exposure-census) | 4 | Offline, anchored UTXO census for the BIP 362 research draft | consensus, storage |
| [`bitcoin-rs-storage-convert`](https://github.com/gosuda/bitcoin-rs/tree/main/tools/storage-convert) | 4 | Offline migration tool for retired datadirs | consensus, chain, storage, index |
| [`bitcoin-rs-divergence-monitor`](https://github.com/gosuda/bitcoin-rs/tree/main/tools/divergence-monitor) | 4 | Out-of-process consensus divergence monitor against reference nodes | none |
Edges that are easy to misread:

- `bitcoin-rs-chain` does not depend on mempool, p2p, index, wire, node, or the binary. It composes consensus and storage capabilities only.
- `bitcoin-rs-p2p` defines the `ChainQuery` and `TxInventory` traits; the node implements them over mempool and index. Mempool never depends on p2p, wire, node, or the binary.
- `bitcoin-rs-wire` depends directly on `bitcoin-rs-storage` for backend-neutral capabilities and shared storage-owned types (`ARCH-04`). It has no dependencies on concrete storage engine crates (`rust-rocksdb`, `surrealkv`, `signet-libmdbx`) and defines or forwards no storage backend features. The node supplies its capabilities through `Context::from_handles(ContextHandles)`. Wire uses those capabilities for storage access and chain operations, without independent database access or transition authority.
- `bitcoin-rs-storage` is the only crate allowed to name storage engine crates (`rust-rocksdb`, `surrealkv`, `signet-libmdbx`, and `tokio` for the SurrealKV bridge only) (`ARCH-02`); only `bitcoin-rs-storage-convert` may name `fjall` and `redb`, to read retired datadirs. Every other crate reaches state through `KvStore`.

Changing a layer assignment, adding a workspace crate, or adding a cross-crate edge requires the three steps in `ARCH-06`: update the gate table, update the architecture contract, and pass `g17_dependency_direction`.

The [architecture chapter](../how/architecture.md) traces how the runtime composes these crates.
