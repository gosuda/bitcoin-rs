# Consensus divergence monitor

`divergence-monitor` is a separate program that watches your bitcoin-rs node next to one or more reference nodes, normally Bitcoin Core. It tells you when the two disagree about which blocks are valid. It runs outside the node: the node never needs it, and block validation never waits for it.

A reference node is a witness, not an authority. The monitor never moves your node to the reference chain, never marks blocks valid or invalid, and never clears a quarantine. At most, and only when you ask for it, it puts your node in consensus quarantine.

## What you need

- A bitcoin-rs node with JSON-RPC enabled.
- At least one reference node on the same network with JSON-RPC enabled. Bitcoin Core 31.1 is the tested reference.
- One auth file per node. An auth file holds one `user:password` line. A Core or bitcoin-rs `.cookie` file already has this form, so you can point at it directly. The monitor reads the file again for each request, so a node that restarts with a new cookie keeps working. While the file cannot be read, the poll is `inconclusive`.

The monitor refuses any URL with an `@` in it, such as `http://user:pass@host:8332`, and does not print that URL back. Credentials go only in auth files, so they never show up in the process list, the log, or the status output.

On a [supported host](install.md#what-the-build-needs), run `./forge setup` once from the repository root.
On other hosts, skip setup and replace `./forge` with `cargo` in the build command.

```sh
./forge build --locked --release -p bitcoin-rs-divergence-monitor
```

## Run it

```sh
./target/release/divergence-monitor \
  --local-url http://127.0.0.1:8332 --local-auth-file "$DATA/.cookie" \
  --reference-url http://127.0.0.1:18332 --reference-auth-file /etc/monitor/core.auth
```

Add `--reference-url` and `--reference-auth-file` again for each extra reference, in the same order.

Plain HTTP sends the RPC password without encryption. Keep every RPC endpoint on loopback. For a reference on another machine, use a protected tunnel, for example `ssh -N -L 18332:127.0.0.1:8332 core-host`, and point the monitor at `http://127.0.0.1:18332`. The monitor refuses a non-loopback plain-HTTP URL unless you pass `--allow-insecure-remote-rpc`; use that flag only when you accept the credential exposure and response-forgery risk.

Useful options:

| Option | Default | Meaning |
| --- | --- | --- |
| `--interval-secs` | 30 | Seconds between polls. The poll time budget is twice this time, or `--request-timeout-secs` when that is longer. A node that the poll did not read in time is `inconclusive`. |
| `--polls` | none | Stop after this many polls and exit with the worst status seen. Without it the monitor runs until you stop it. |
| `--confirm-depth` | 6 | How deep a block must be in the accepting chain before a disagreement about it can be confirmed. Also the depth used to compare the two active chains. Also the lag limit: a reference this many blocks or more below your node is `inconclusive`, unless it has a finding. A value of 1 makes a one-block lead of your node `inconclusive`. |
| `--stall-polls` | 10 | How many polls in a row the reference must stay ahead of your node, with your tip still, before the monitor reports a stall. The finding stays until your tip moves or the reference is no longer ahead. Only polls in which both nodes answered count. |
| `--request-timeout-secs` | 10 | Time limit for each RPC call, from connecting to the end of the reply. Looking up a host name is not counted, so use an IP address such as `127.0.0.1`. |
| `--set-quarantine` | off | On a confirmed divergence, ask the local node to enter consensus quarantine. |
| `--allow-insecure-remote-rpc` | off | Permit non-loopback plain-HTTP RPC endpoints. This exposes the password and lets a network attacker forge reference replies. |
| `--verbose` | off | Also log clear polls. |

## Reading the output

Each poll writes one JSON line to standard output. Alarms go to the log on standard error. The line includes the overall status, entries for the local node and each configured reference, the findings, and the settings that grade the poll (`confirm_depth`, `stall_polls`, `poll_budget_secs`, `set_quarantine`). When the monitor reads a node, it shows that node's tip, chainwork, and software version. A successful local read also shows `quarantined` and `unsaved_record`. If the local read fails, `local` holds only `error`. Each reference still has a named entry, but it is `inconclusive` and its `node` is `null` because the monitor skips the comparisons. If it could not read a reference, that reference's `node` is `null`. The monitor cuts text from a node to 256 bytes and replaces control characters with `?`.

A verdict conflict shows the block hash, height, and parent, both verdicts, and `accepting_confirmations`. A `chains-differ-at-buried-height` finding gives the height, both hashes, and the last common ancestor. A `local-tip-stalled` finding gives both tip heights and the number of polls in the stall.

With `--set-quarantine`, a `confirmed` poll in which your node is clear or holds the quarantine in memory only also gives a `quarantine` object. It reports the request result or explains why the monitor sent no request. In each other poll, `quarantine` is `null`. If the request fails and the monitor then cannot read the state back, `quarantine.quarantined` is `null`: the state is unknown, so call `getconsensusquarantine` on your node.

| Status | Meaning | Exit code |
| --- | --- | --- |
| `clear` | No disagreement found. | 0 |
| `inconclusive` | A node did not answer or answered something malformed, a reference is on a different network, a reference is still syncing, or a reference is `--confirm-depth` blocks or more below your node and has no finding. This says nothing about consensus. | 3 |
| `suspected` | Something looks wrong but the evidence is not strong enough to call it a split. | 4 |
| `confirmed` | Both sides gave conflicting verdicts on the same block, and the accepting side has buried it. | 5 |

Exit code 1 means the monitor could not start, for example because an auth file is unreadable. Exit code 2 means a bad command line. When the monitor completes `--polls`, it exits with the worst status it saw. If it cannot write a status line, it stops and logs the error, even without `--polls`. It exits with the worst non-clear status it saw (3 to 5), including the poll it could not write. If it cannot write a status line and every poll so far was clear, it exits with code 6.

### What does not raise an alarm

These are normal and stay `clear`:

- Different tip hashes, for example two miners finding a block at the same height.
- A reference that is a few blocks ahead for a short time, or your node being fewer than `--confirm-depth` blocks ahead of the reference.
- An ordinary reorg that does not interrupt a verdict comparison.
- A competing block that is not yet buried by `--confirm-depth` blocks.

A failed RPC call, a timeout, or a reference that is still syncing is `inconclusive`. A reference that is `--confirm-depth` blocks or more below your node is also `inconclusive`, unless it has a finding about a block that it holds. None of these counts as a verdict, and none shows as `clear`.

Each rejection entry the monitor reads must have a string category. If the category is missing or has another type, the local read fails and the poll is `inconclusive`. The monitor skips categories that it does not use.

If a call fails, a reply is malformed, or the poll time budget ends while the monitor compares a reference, that reference is `inconclusive` and shows no finding. This holds even when the monitor had already graded a finding for it. The next poll starts the comparison again.

The monitor follows parent hashes from the rejected branch tip when it checks a conflict of the form `local-accepts-reference-rejects`. If either the rejected tip or the local tip from the start of the poll is no longer active when the monitor checks it, the comparison is `inconclusive` and cannot trigger quarantine. A long branch can take more time than the poll budget allows.

### Suspected findings

- `chains-differ-at-buried-height`: the two active chains have different blocks at a height that both sides have buried. The finding includes the last height where they still agree.
- `local-tip-stalled`: for `--stall-polls` polls in a row, your node stayed at one height and the reference was ahead of it in every poll. The finding ends when your node moves or the reference is no longer ahead. A poll in which the reference is inconclusive shows no finding and does not add to the count. A reference that gets the next block one poll before your node does not count.
- A verdict conflict that does not meet every condition for `confirmed` below.

### Confirmed findings

- `reference-accepts-local-rejects`: the reference has the block in its active chain, and your node recorded it as `consensus-invalid`.
- `local-accepts-reference-rejects`: your node has the block in its active chain, and the reference holds it in an `invalid` branch. Core does not say which block of the branch it rejects. Core always follows the valid chain with the most work, so the monitor names the lowest block of the branch that has more work than the reference tip. The reference rejects that block or a block below it. The finding also gives `branch_start_height` and the branch tip, so the bad block lies between the branch start and the named block.

Both directions need all of the following to be `confirmed`:

- The block is at least `--confirm-depth` blocks deep in the accepting chain.
- The accepting chain has more total work than the rejecting chain.
- The rejection is a consensus verdict. A block you removed with `invalidateblock` on your own node shows as `operator-invalidated` and stays `suspected`. When your node has an invalid branch but no longer lists why, the conflict shows as `invalid-unknown-category` and also stays `suspected`.

Your node keeps its rejection list in memory only, and a restart empties it. In a test with `invalidateblock`, the rejected branch also disappeared from `getchaintips` after a restart. After a restart the monitor can therefore see no conflict at all, so save the evidence before you restart.

With several references, the poll is `confirmed` only when every reference confirms. If one reference agrees with your node, the poll is `suspected`.

## Automatic quarantine

With `--set-quarantine`, the first confirmed poll calls `setconsensusquarantine` on your node with source `divergence-monitor`, the block hash and height, and a short detail line with both heights, chainworks, and versions. The node then stops handing out mining work, refuses pool payout requests, and answers Esplora and REST reads with an error, while sync and diagnostics keep running. See [`API-39`](https://github.com/gosuda/bitcoin-rs/blob/main/docs/contracts/external-api.md#api-39-consensus-quarantine-surfaces) for the full effect.

The call has its own request time limit. The poll time limit does not apply to it. The monitor does not call it again while the node is quarantined and has saved the record. It never clears the quarantine; that is your decision. A restart of the node does not clear a saved quarantine either.

The node answers this call only after the pool block submissions, generated block submissions, payout calls, and pool reconcile pages that are in progress have ended. This wait has no upper bound, so the call can reach its time limit while your node is already quarantined and waiting. The call then has no answer. A call also has no answer when the connection closes or resets after the monitor sent the whole call and before any byte of a reply arrives. The monitor reads the state back and shows it with an `error`. An `error` means that the call did not succeed, even when `quarantined` is `true`. The monitor does not call again while your node is quarantined, because a second call waits on the node too. In each confirmed poll that would call again, the line shows the state that the monitor reads and an `error` that says it sent no call. The monitor calls again when it reads your node as clear. A restart of the monitor forgets that a call had no answer.

The node can fail to save the record, for example when its disk is full. The call then answers an error, but the node stays quarantined. The quarantine is now in memory only, and a restart would lose it. The monitor logs this at error level and shows the node's `unsaved_record` in its status line. It repeats the call at each confirmed poll until the node answers without an error. After a call that had no answer, it waits until it reads your node as clear, as described above. The node also tries to save the record again by itself. Fix the cause on the disk. If you restart the node before the record is saved, set the quarantine again.

Leave `--set-quarantine` off until you have watched the monitor on your network for a while and trust its references.

## When an alarm fires

1. **Keep the evidence.** Save the monitor's JSON lines and both nodes' logs. Run `getconsensusquarantine` on your node and save the output; its rejection list lives only in memory and a restart empties it. Save `getchaintips` from both nodes. Fetch the raw bytes of the named block from whichever node has them with `getblock <hash> 0`.
2. **Do not wipe anything.** Do not delete, reindex, or overwrite the data directory. If you need to experiment, stop the node and copy the data directory first.
3. **Contain it.** If the monitor did not already do it, run `setconsensusquarantine` yourself while you investigate a credible finding. If the call answers an error, the node can still be quarantined with an unsaved record, so repeat the call until it answers without an error. If the call does not answer, the node can be quarantined and waiting for work in progress, so run `getconsensusquarantine` before you repeat the call. Stop any miners pointed at the node.
4. **Find the first divergent block.** The finding names it. For `local-accepts-reference-rejects`, the bad block can also be lower, down to `branch_start_height`. For a `chains-differ-at-buried-height` finding, start from the last common height it reports.
5. **Reproduce and classify.** Feed the block bytes to a fresh node of each implementation on the same network and parent chain. Decide which side is wrong, and whether it is a consensus rule difference, a bug, corrupted storage, or a wrong configuration. Corrupted storage belongs to the normal recovery path in [Sync, recovery, and pruning](sync-and-recovery.md), not to a consensus fix.
6. **Fix and review.** Deploy a reviewed fix. A reference that was wrong needs its own fix or replacement.
7. **Revalidate.** Restart the node with the fixed build. Use `reconsiderblock` to remove a manual invalidation if you want to revalidate that block. Check with `getchaintips` and the monitor that the node follows the expected chain. If it does not, sync the fixed build into a new data directory and keep the old one as evidence.
8. **Reconcile.** Check that indexes and mining work follow the corrected chain before you send miners back.
9. **Clear.** Run `clearconsensusquarantine "<why it is safe now>"`. The reason goes to the node log. If the call answers an error, repeat it until it answers without an error.
10. **Follow up.** Write a postmortem. Turn the block that caused the split into a regression vector in the test suite.

## Limits

- Core does not say why it marks a block invalid. If someone runs `invalidateblock` on a reference node, the monitor cannot tell that apart from a real consensus rejection and can report `confirmed`. Do not use `invalidateblock` on a reference node.
- The monitor sees only what RPC shows. It cannot inspect block contents, so it cannot tell which rule failed.
- It compares at most 16 invalid branches per node and 64 rejection entries per poll, and keeps no history except the last `--stall-polls` tip heights and, in memory only, whether a quarantine call had no answer.
- A reply that nests arrays and objects more than 32 levels deep is malformed, and the node that sent it is `inconclusive`.
- Core reports initial block download until its tip is recent. On a network with few blocks, a reference that restarted can stay `inconclusive` for that reason.
- Your node does not record header rejections. A divergence in a header rule can show only as a stall or as active chains that differ at a buried height. Both are `suspected` and never `confirmed`.
- If your node reorganizes away from the tip block of a branch that a reference reports as `invalid`, the monitor cannot tie that branch to your chain, even when your chain still holds a lower block of it. That reference is then never `confirmed` through that branch, so `--set-quarantine` does nothing for it. Once your tip is `--confirm-depth` blocks or more above the reference, it reads `inconclusive` unless it has another finding. Check such a reference by hand.
- It does not read mempool policy. Transaction policy differences never raise an alarm.
- It speaks plain HTTP only. Keep RPC on loopback or a trusted network. A party on the network path can read the credentials and change the replies. With `--set-quarantine`, forged replies can put your node in quarantine.
- A gateway or proxy in front of your node can send its own reply, for example HTTP 504, while your node still waits. The monitor reads that reply as an answer and can call again. Point `--local-url` at the node itself.
