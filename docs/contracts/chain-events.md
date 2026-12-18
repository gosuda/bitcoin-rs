# Chain events contract


Owners:
- Durable commit and stable publication:
  `crates/chain/src/lib.rs` and its connect/disconnect/window modules
- Mempool reconciliation and canonical lifecycle:
  `crates/mempool/src/gateway.rs`, `crates/mempool/src/pool.rs`
- Node dispatch: `crates/node/src/chain_effects.rs`
- Bounded observer delivery and gap accounting:
  `crates/mempool/src/gateway.rs`, `crates/mempool/src/mutation.rs`, `crates/wire/src/zmq.rs`
- Index wake and consumer reconciliation:
  `crates/index/src/runtime.rs`, `crates/index/src/reconcile.rs`

## Clauses

### `EVT-01`: Coherent snapshot cell and process epoch

- `ChainSnapshot { epoch, sequence, tip_hash, tip_height }` is a coherent, non-torn view of the applied tip.
- The single writer replaces the whole cell under one `RwLock`.
- A reader MUST NOT see a torn mix of two commit points.
- `epoch` is a persisted, strictly monotonic counter per data dir. It changes only across process restarts.
- `sequence` advances once per committed connect and once per committed disconnect.
- It starts at `1` on the first record of a run; `0` means no committed event occurred yet in this run.
- The snapshot is a live value. It is never persisted per event.
- Readers use `Chainstate::chain_snapshot()` (via `NodeState::chainstate()`).

### `EVT-02`: Ordered commit and best-effort observer delivery

- Chainstate first takes the transition reservation for a connect, window, local submission, or reorg. It then asks the observer to reserve the mempool generation. `begin_chain_change` releases the mempool writer before returning its guard. The generation stays reserved through mutation and settlement.
- With both fences held, the apply path runs in this order:
  1. Begin the authoritative chainstate mutation.
  2. Build exact forward and undo facts without mutating the public stable view.
  3. Append required body and undo frames. Sync files and required directory entries.
  4. Apply one atomic storage batch containing coins, metadata, and the new durable head. Wait for durable completion.
  5. Publish the committed chain and coin view.
  6. Chainstate delivers the committed outcome to its `ConnectObserver`. The node's `ChainFollowers::on_connect` calls `MempoolGateway::settle_block_facts` synchronously. The gateway calls `Mempool::settle_for_block` to record the commit. `Mempool::remove_for_block` updates the fee estimator, removes confirmed transactions, and removes transactions that conflict with the block and their descendants. It updates the graph and fee state. Valid children of confirmed transactions stay in the mempool.
  7. The observer dispatches node-owned effects in commit order while chainstate holds the reservation. During reorg it also reconsiders disconnected transactions before it settles the mempool generation.
  8. Chainstate calls the observer to publish the stable mempool generation after alignment and reconsideration.
  9. Release the chainstate transition. Disconnect checkpoint debt is published only after both the mempool generation and chain transition are stable, so checkpoint I/O does not extend the mutation fence.
- A failure before stable publication leaves the fence closed until explicit recovery. A guard destructor MUST NOT reopen the fence after an error.
- Observer delivery is bounded.
- The commit path MAY enqueue an observer record while the transition is held to preserve ordering.
- A slow consumer drains on its own thread.
- It MUST NOT hold the mempool writer, chain transition reservation, or a storage lock while doing slow downstream work.
- The mempool MUST complete the settlement and estimator accounting in step 6 before it publishes a stable generation. `MempoolObserver` delivers mutation notifications. It does not perform settlement or estimator accounting.

### `EVT-03`: Consumer cursor and positional reconciliation

- `ConsumerCursor { epoch, sequence, height, hash }` names the chain state that consumer rows mirror.
- Durable form is `epoch` (8 LE), `sequence` (8 LE), `height` (4 LE), and `hash` (32 LE).
- A cursor from an older epoch keeps its rows but loses its advisory identity. The consumer re-plans from its row position before trusting it.
- Row mutations and the cursor commit in one consumer-owned atomic batch.
- The index runtime is the reference consumer. Later index consumers copy this shape.

### `EVT-04`: Consumer error isolation and row retention

- Per-capability watermarks select rollback or forward legs.
- Optional index commit failure MUST NOT block ordinary chain progress.
- A missing body stops the applicable forward or rollback leg according to `IDX-06` and `IDX-07`. These clauses distinguish a retry, a capability outage, and a worker failure.
- It MUST NOT block the apply path.
- A restart re-plans from the persisted pointer.

### `EVT-05`: Durable disconnect marker and chain-change proof

- An authoritative block disconnect arms a disconnect marker in the undo store before the UTXO mutation, not on the error path.
- A process that dies during rollback writes no error; the marker detects the incomplete state.
- The marker carries `(height, block_hash, phase)`.
- `ChainTransition` is the chainstate mutation capability and owns only chainstate admission/transition authority.
- The node separately owns the mempool `ChainChangeGuard`; cross-domain coupling is composition, not a chainstate dependency.
- The `UndoStore` trait abstracts the durable marker over all retained backends.
- A marker that survives to startup no longer refuses it. Recovery reconciles the certified durable-head chain with the restored state. It rewinds a checkpoint the disconnect outran and replays a gap that trails it. Recovery publishes a clean checkpoint and retires the marker only after that publication is durable (`recovery.md` `RCV-15`).
- Divergence means durable evidence that the head chain cannot authenticate, such as a missing body or undo row. Divergence still fails closed with the marker retained.

### `EVT-06`: Public settled polling and positional replay

- `Node::settled_snapshot`, `subscribe_chain`, `poll_chain` and `pin_chain` capture through the existing stable-read domain and require a stable mempool generation.
- A transition, shutdown or recovery-required fence is unavailable.
- No commit, durable-head, follower or lock-order protocol is changed.
- Subscription is polling, with no queue, callback, worker or durable log.
- Hints name the previous observed cursor and a pinned target.
- Multiple commits, epoch changes and non-adjacent moves signal a gap.
- Intermediate committed reorg prefixes are not guaranteed.
- Consumer persistence remains consumer-owned.
- A subscription cursor records observation, not successful application.
- `replay_chain(from_hash, target, limit)` reconciles positions, disconnecting before connecting.
- It copies at most 256 header steps with a shared 4096-hop ancestry budget per call, then releases locks before consumer work.
- Consumers advance their applied hash only after applying each step, keep the target fixed across batches, and poll again afterward.
- Consumers MAY re-pin when ancestry is unavailable or the target has become stale.
- Opaque targets belong to the minting node run.
- They pin identity, not body retention or apply admission.
- After restart a persisted observation cursor detects an epoch gap; re-pin and reconcile from the consumer's actual hash.
- Unknown headers, unavailable ancestry and missing/pruned bodies are explicit errors.
- Fetch bodies separately with `block_by_hash`; never mark a failed body applied.
- Replay reconstructs a path, not a historical event log.

## Startup crash recovery

On daemon start, `NodeState::open` delegates authoritative recovery to `crates/chain/src/recovery.rs` and reconciles to the committed applied tip. Chain-event consumers therefore reconcile against the durable applied tip. System-level convergence after crash, lost write, and reorg is owned by [recovery.md](recovery.md).

## Verification boundaries

Chain-feed, applied-chain publication, and index-runtime tests exercise bounded delivery, missed commits, branch changes, refusal, restart, and unsettled fences. The durable/recovery boundaries remain with their storage and chainstate owners.

## Vocabulary

Terms used above are defined in [`../../CONCEPTS.md`](../../CONCEPTS.md):
chain snapshot, chain-event hint, reconciliation consumer, consumer cursor, chain generation.
