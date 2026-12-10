# Summary

[Introduction](introduction.md)
[What works today](status.md)

# Run a node

- [Install](run/install.md)
- [First start](run/first-start.md)
- [Configuration](run/configuration.md)
- [Networks and the data directory](run/networks-and-data.md)
- [Storage and memory](run/storage.md)
- [Sync, recovery, and pruning](run/sync-and-recovery.md)
- [Shutdown and upgrades](run/shutdown-and-upgrade.md)
- [Logs, metrics, and stalls](run/observability.md)
- [Run with Docker Compose](run/docker-compose.md)
- [Run on Kubernetes with Helm](run/kubernetes.md)
- [Consensus divergence monitor](run/divergence-monitor.md)

# Use the node

- [RPC](use/rpc.md)
- [REST and Esplora](use/rest-esplora.md)
- [ZeroMQ notifications](use/zmq.md)
- [Transaction and script-hash indexes](use/indexes.md)
- [Mining and the native pool](use/mining-and-pool.md)
- [Mempool policy](use/mempool-and-policy.md)

# Embed the crates

- [Overview](embed/overview.md)
- [Node lifecycle](embed/lifecycle.md)
- [Crate map](embed/crates.md)

# How it works

- [Architecture](how/architecture.md)
- [Startup](how/startup.md)
- [Validation](how/validation.md)
- [Block connect and reorg](how/block-connect-and-reorg.md)
- [Header sync and block download](how/header-sync-and-block-download.md)
- [Chain state and storage](how/state-and-storage.md)
- [Atomic durability](how/durability-and-commit.md)
- [Checkpoints and recovery](how/checkpoints-and-recovery.md)
- [UTXO snapshot export and offline block replay](how/snapshots-and-assumeutxo.md)
- [Pruning](how/pruning.md)
- [Peer-to-peer networking](how/p2p.md)
- [BIP324 and peer management](how/bip324-and-peer-management.md)
- [Mempool](how/mempool.md)
- [Mempool admission](how/mempool-admission.md)
- [Indexes](how/index.md)
- [Index state, reconciliation, and bundles](how/index-bundles-and-reconciliation.md)
- [Native pool ledger](how/pool-ledger.md)
- [RPC server](how/rpc-server.md)
- [Node runtime](how/node-runtime.md)

# Trust and evidence

- [Compatibility with Bitcoin Core](trust/core-compatibility.md)
- [BIP support](trust/bip-support.md)
- [Verification: tests, fuzzing, proofs](trust/verification.md)

# Contribute

- [Build and test](contribute/build-and-test.md)
- [Contracts and evidence](contribute/contracts.md)
- [Source and test organization](contribute/source-organization.md)
- [Report a security problem](contribute/security.md)

# Reference

- [Command-line flags](reference/cli.md)
- [Configuration keys](reference/config-keys.md)
- [Glossary](reference/glossary.md)
