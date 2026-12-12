---
name: bitcoin-rs-compose
description: Deploy and operate a bitcoin-rs Bitcoin full node on a Docker host with the Docker Compose files in deploy/compose of the gosuda/bitcoin-rs repository. Use it to deploy, start, check, stop, back up, upgrade, or remove a bitcoin-rs node with Docker or Docker Compose. Also use it to roll back or troubleshoot such a node, or to call its RPC. For Kubernetes or Helm, use the bitcoin-rs-helm skill.
license: Apache-2.0
compatibility: Needs Docker with Docker Compose v2.24 or later, git, openssl, and a checkout of github.com/gosuda/bitcoin-rs. The scripts need bash.
---

# bitcoin-rs with Docker Compose

This skill runs one bitcoin-rs node with the files in `deploy/compose`. It gives the order of the steps, the check after each step, and the actions that need the operator's approval. The operator guide explains each file and value: [Run with Docker Compose](https://gosuda.github.io/bitcoin-rs/run/docker-compose.html). In a checkout, the guide is `docs/book/src/run/docker-compose.md`.

## Safety rules

Ask the operator, and wait for a clear yes, before you do one of these actions:

- Start a node on `mainnet`. The initial sync takes days and uses a large amount of disk and bandwidth.
- Make RPC, metrics, or the public API reachable from outside the host. This includes a host IP other than `127.0.0.1` for these ports, a firewall change, and a tunnel to the internet.
- Run `docker compose down --volumes` or `docker volume rm`, or delete a file in the data volume.
- Stop or restart a node that other systems use.
- Change the image to one with a different schema epoch, or run `tools/storage-convert`.

Never do these actions:

- Write the RPC password into a tracked file, a log, a command that you show, or your reply. The password goes only into `.env`, which git ignores. Do not print `.env`.
- Read the `.cookie` file to reach RPC from outside the node.
- Delete `.lock` to start a second node on the same volume.
- Stop the node with `docker kill`, `docker compose kill`, `SIGKILL`, or `docker compose stop --timeout 0`.
- Deploy with the `latest` or `edge` tag.
- Tell the operator that the node is production-ready. The project does not make that claim.

Each step ends with a check. Report the result to the operator with its evidence: the command and the relevant output line. If a check fails, stop and read [references/troubleshooting.md](references/troubleshooting.md).

In the commands, `<skill>` is the absolute path of this skill's directory, for example `<checkout>/.agents/skills/bitcoin-rs-compose`.

## 1. Choose the network

Use `regtest` for a first run or a test. If the operator names another network, use that network. For `mainnet`, apply the safety rules.

| Network | `NODE_P2P_PORT` | `NODE_RPC_PORT` |
| --- | --- | --- |
| `mainnet` | 8333 | 8332 |
| `testnet3` | 18333 | 18332 |
| `testnet4` | 48333 | 48332 |
| `signet` | 38333 | 38332 |
| `regtest` | 18444 | 18443 |

## 2. Run the preflight checks

Work in `deploy/compose` of a checkout. If there is no checkout, clone it:

```sh
git clone https://github.com/gosuda/bitcoin-rs && cd bitcoin-rs/deploy/compose
```

Make sure that these conditions are true:

1. `docker compose version` shows v2.24 or later.
2. The two ports of the network are free. `lsof -nP -iTCP:<port> -sTCP:LISTEN` shows nothing for each port.
3. The Docker data root has enough free disk. Find it with `docker info --format '{{.DockerRootDir}}'`, then run `df -h` on it. For `signet` and `mainnet`, compare the free disk with [Storage and memory](https://gosuda.github.io/bitcoin-rs/run/storage.html). `regtest` needs less than 1 GB.
4. `docker compose ls --all` shows no project `bitcoin-rs-<network>`. If one exists, the node is already deployed. Operate it, and do not deploy again.

## 3. Choose the image

Use a published image, pinned by digest:

```sh
docker pull ghcr.io/gosuda/bitcoin-rs:sha-<commit>
docker image inspect --format '{{index .RepoDigests 0}}' ghcr.io/gosuda/bitcoin-rs:sha-<commit>
gh attestation verify oci://ghcr.io/gosuda/bitcoin-rs@sha256:<digest> -R gosuda/bitcoin-rs
```

A version tag `X.Y.Z` is also correct. If the pull fails with `denied` or `unauthorized`, the package is not public. Then build the image from the checkout: leave `NODE_IMAGE` unset, and the first `docker compose up` builds `bitcoin-rs:local`. The build takes several minutes.

Check: `NODE_IMAGE` in `.env` has the form `ghcr.io/gosuda/bitcoin-rs@sha256:<digest>`, has a version tag, or is not set.

## 4. Write the configuration

```sh
cp .env.example .env
sed -i.bak "s/^BITCOIN_RS_RPC_PASSWORD=.*/BITCOIN_RS_RPC_PASSWORD=$(openssl rand -hex 32)/" .env && rm .env.bak
```

Then edit `.env` with a tool that does not show its content:

- Set `BITCOIN_RS_NETWORK`, `NODE_P2P_PORT`, and `NODE_RPC_PORT` from the table in step 1.
- For a network other than `regtest`, delete the line `BITCOIN_RS_DNS_SEEDS_ENABLED=false`, so that the node finds peers.
- Keep `NODE_P2P_HOST_IP=127.0.0.1`, unless the operator wants inbound peers. Inbound P2P on `0.0.0.0` is normal for a public node, but tell the operator.
- Set `NODE_IMAGE` from step 3.
- Add other `BITCOIN_RS_*` keys only from the [configuration keys reference](https://gosuda.github.io/bitcoin-rs/reference/config-keys.html). The node skips unknown `BITCOIN_RS_*` names without an error.

Check: `git check-ignore -q .env` succeeds, and `grep -c '^BITCOIN_RS_RPC_PASSWORD=.' .env` prints `1`.

## 5. Start the node and check it

```sh
docker compose up --detach
```

The health check calls RPC, and it allows 5 minutes for the start. Then make sure that these conditions are true:

1. `docker compose ps` shows the node as `(healthy)`, and the RPC port starts with `127.0.0.1:`.
2. `<skill>/scripts/rpc.sh getblockchaininfo` prints a `chain` value for the intended network: `main`, `test`, `testnet4`, `signet`, or `regtest`. Run it from `deploy/compose`, or give that directory with `-C <checkout>/deploy/compose`.
3. `docker compose logs bitcoin-rs | grep 'bitcoin-rs node booting'` shows the intended network and keys. The line shows the password as `<redacted>`.

## 6. Operate the node

| Task | Command | Check |
| --- | --- | --- |
| Status | `<skill>/scripts/rpc.sh getblockchaininfo` | `blocks`, `headers`, and `initialblockdownload` |
| Logs | `docker compose logs --tail 200 bitcoin-rs` | One JSON object per line |
| Clean stop | `docker compose stop` | Exit code `0` in `docker inspect`, and the log line `bitcoin-rs node exited cleanly` |
| Start again | `docker compose up --detach` | The log line `restored chainstate checkpoint` |
| Remove the containers | `docker compose down` | The volume `bitcoin-rs-<network>_data` stays |

`rpc.sh [-C <dir>] <method> ['<params>']` calls one RPC method. `<dir>` is the directory with `compose.yaml` and `.env`, and the default is the current directory. `<params>` is a JSON array, and the default is `[]`. The script reads the credentials inside the container and gives them to `curl` on standard input. They are thus not in a command line, in the output, or in the shell history. The exit status is nonzero if the call fails.

If the stack uses `compose.metrics.yaml` or `compose.public.yaml`, give the same `-f` list to every command, `stop` and `down` included. Metrics go to Prometheus on `127.0.0.1:9090`. The public API needs `BITCOIN_RS_PUBLIC_ALLOWED_HOSTS` in `.env`. It serves the Esplora routes. REST needs `BITCOIN_RS_REST=true` in `.env`.

For a backup, an upgrade, or a rollback, read [references/upgrade-and-recovery.md](references/upgrade-and-recovery.md).

## 7. RPC from another computer

Keep RPC on `127.0.0.1`. Give the operator an SSH tunnel. `<rpc-port>` is the `NODE_RPC_PORT` value of the network:

```sh
ssh -N -L <rpc-port>:127.0.0.1:<rpc-port> <user>@<docker-host>
```

Tell the operator that RPC uses HTTP Basic authentication without encryption. Any other exposure needs the operator's approval. Give the password to the operator only through `.env` on the host, never in your reply.

## 8. Troubleshoot

Read the error text in `docker compose logs bitcoin-rs` or in the output of the failed command. Then find the cause and the action in [references/troubleshooting.md](references/troubleshooting.md).
