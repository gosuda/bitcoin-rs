# divergence-monitor

`divergence-monitor` polls a bitcoin-rs node and one or more reference nodes over JSON-RPC and reports consensus divergence. It runs outside the node. It reads chain state, and it writes only one call: `setconsensusquarantine`, when the operator gives `--set-quarantine` and the divergence is confirmed.

The [operator guide](../../docs/book/src/run/divergence-monitor.md) explains setup, the output, the exit codes, and the incident runbook. [`CORE-08`](../../docs/contracts/core-differential.md#core-08-out-of-process-divergence-classification) and [`CORE-09`](../../docs/contracts/core-differential.md#core-09-quarantine-request-on-confirmed-divergence) own the behavior.

## Verification

Unit tests use fake RPC nodes and need no daemon:

```sh
cargo test --locked -p bitcoin-rs-divergence-monitor --bin divergence-monitor
```

The process test runs the tool against pinned Bitcoin Core 31.1 and a bitcoin-rs node. It finds Core the same way as the `e2e` harness (`BITCOIN_RS_REFERENCE_BITCOIND`, then the default install paths):

```sh
cargo build --locked -p bitcoin-rs
cargo test --locked -p bitcoin-rs-divergence-monitor --test suite
```
