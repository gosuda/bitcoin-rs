# Troubleshooting a Compose node

Find the error text in `docker compose logs bitcoin-rs` or in the output of the failed command. Each log line is one JSON object, and the text is in `fields.message` or in an error field. Do the action, then do the check of the step that failed again.

| Error text or symptom | Cause | Action |
| --- | --- | --- |
| `required variable BITCOIN_RS_RPC_PASSWORD is missing a value` (or another variable name) | A required value in `.env` is empty, or `.env` does not exist. | Set the value that the message names. For the password, use the `sed` command of step 4. Do not print `.env`. |
| `Cannot write to directory '/data'; check permissions.` | The data volume does not belong to UID `10001`. A bind mount can cause this, and so can a `data-owner` service that did not run. | Use the named volume of `compose.yaml`. For a bind mount, ask the operator before you run `chown -R 10001:10001` on the directory. |
| `Cannot obtain a lock on directory /data. bitcoin-rs is probably already running.` | Another node uses the same volume. | Find the other node with `docker ps --filter volume=<volume>` and stop it cleanly. Never delete `.lock`. |
| `failed to parse TOML config` with `unknown field` | A key in a TOML file is not a configuration key. | Correct or remove the key. The message lists the valid keys. |
| A `BITCOIN_RS_*` value in `.env` has no effect | The name is misspelled. The node skips unknown `BITCOIN_RS_*` names. | Compare the name with the configuration keys reference and with the `bitcoin-rs node booting` line. |
| `RPC password must not use the publicly known legacy default` | The password is `bitcoin-rs`. | Generate a new password with the `sed` command of step 4. |
| `CURRENT_SCHEMA is not the current datadir schema epoch` and the container restarts again and again | The image uses a different schema epoch than the data. The data is not changed. | Stop the stack with `docker compose stop`. Then follow the rollback in [upgrade-and-recovery.md](upgrade-and-recovery.md). Ask the operator before a conversion or a resync. |
| `docker inspect --format '{{.State.OOMKilled}}' <container>` prints `true` | The container used more memory than the host or the limit allows. | Lower `BITCOIN_RS_DBCACHE_MB`, or give the host more memory. The next start replays from the durable head. The mempool starts empty, unless an older snapshot exists. |
| No `bitcoin-rs node exited cleanly` line after a stop | The grace period ended before the clean path ended, or the node was killed. | Set `NODE_STOP_GRACE_PERIOD` in `.env` to a longer time, for example `10m`. Never use `docker kill`. |
| The node is not `(healthy)` after 5 minutes, and the log shows recovery or replay | Recovery after an abrupt stop is in progress. RPC binds only after it ends. | Wait, and read the log. Do not restart the container, because a restart starts the recovery again. |
| `port is already allocated` or `address already in use` | Another process uses the P2P or RPC port. | Find it with `lsof -nP -iTCP:<port> -sTCP:LISTEN`. Stop it, or choose other ports in `.env`. |
| A pull of `ghcr.io/gosuda/bitcoin-rs` fails with `denied` or `unauthorized` | The package is not public, or the reference is wrong. | Make sure that the digest or tag exists. Else, build from the checkout: remove `NODE_IMAGE` from `.env`. |
| `getblockchaininfo` shows `initialblockdownload: true` for a long time | The initial sync is in progress. On `mainnet` it takes days. | Report `blocks`, `headers`, and `verificationprogress` to the operator. This is not an error. |

If no row matches, report the error text and the last 50 log lines to the operator. Remove the password from anything that you report.
