# Run with Docker Compose

The files in [`deploy/compose`](https://github.com/gosuda/bitcoin-rs/tree/main/deploy/compose) run one node with Docker Compose. This chapter starts a regtest node, calls RPC, stops it cleanly, and then covers other networks, metrics, the public API, backups, and upgrades. Run every command from `deploy/compose` in a checkout of this repository.

The transcripts come from Docker Compose v5.8.1. The Compose file needs Docker Compose v2.24 or later, because it uses the `required` field of `env_file`.

## What the files do

| File | Purpose |
| --- | --- |
| `compose.yaml` | The node service and a one-shot `data-owner` service. `data-owner` gives the data volume to UID `10001`, the user that the image runs as. |
| `.env.example` | The template for `.env`: network, ports, RPC credentials, image, and node configuration. |
| `compose.metrics.yaml` | Turns on node metrics and adds a Prometheus service. |
| `compose.public.yaml` | Serves Esplora reads on a second port, and REST reads if REST is on. |

Docker Compose reads `.env` for the `NODE_*` values. The Compose file also passes every `BITCOIN_RS_*` line in `.env` to the node as an environment variable. The node skips `BITCOIN_RS_*` names that it does not know, so a misspelled name has no effect. Read the `bitcoin-rs node booting` log line to see the configuration that the node resolved.

The image is the one that the repository `Dockerfile` builds. It uses the `kernel` validation engine and has no ZeroMQ support. [Install](install.md#docker) describes the image.

## Start a regtest node

Create `.env` and give it a random password:

```sh
$ cp .env.example .env
$ sed -i.bak "s/^BITCOIN_RS_RPC_PASSWORD=.*/BITCOIN_RS_RPC_PASSWORD=$(openssl rand -hex 32)/" .env
$ docker compose up --detach
```

Without `NODE_IMAGE` in `.env`, the first `up` builds the image from the checkout. The build takes several minutes. Without a password, Compose stops before it starts any container:

```
error while interpolating services.bitcoin-rs.environment.BITCOIN_RS_RPC_PASSWORD: required variable BITCOIN_RS_RPC_PASSWORD is missing a value: Set BITCOIN_RS_RPC_PASSWORD in .env
```

The project name comes from the network, so the regtest project is `bitcoin-rs-regtest`. The `data-owner` container runs once and exits. When RPC answers, the node container becomes healthy:

```sh
$ docker compose ps
NAME                              STATUS                   PORTS
bitcoin-rs-regtest-bitcoin-rs-1   Up 6 seconds (healthy)   8332-8333/tcp, 127.0.0.1:18443-18444->18443-18444/tcp
```

RPC is published on `127.0.0.1` only. In `.env.example`, `NODE_P2P_HOST_IP` also keeps the regtest P2P port on loopback.

## Call RPC

Compose gives the node an RPC user and password, so the node does not write a cookie file. Use the user and password from `.env`. The parentheses run the command in a subshell, so the values of `.env` do not stay in your shell:

```sh
$ ( set -a; . ./.env; set +a
  curl -s --user "$BITCOIN_RS_RPC_USER:$BITCOIN_RS_RPC_PASSWORD" \
  -H 'content-type: application/json' \
  -d '{"jsonrpc":"1.0","id":"1","method":"getblockchaininfo","params":[]}' \
  http://127.0.0.1:18443/ )
```

Trimmed to a few fields:

```json
{
  "chain": "regtest",
  "blocks": 0,
  "headers": 0,
  "initialblockdownload": true,
  "pruned": false
}
```

> **Warning** RPC uses HTTP Basic authentication without encryption. Keep the RPC port on loopback. For a remote client, use an SSH tunnel or a TLS proxy that you operate.

## Read the logs

```sh
$ docker compose logs bitcoin-rs
```

Each line is one JSON object, as [Logs, metrics, and stalls](observability.md) describes. The startup lines show the listeners inside the container:

```
{"timestamp":"...","level":"INFO","fields":{"message":"rpc listener bound","addr":"0.0.0.0:18443","surface":"Shared"},"target":"bitcoin_rs_node::lifecycle"}
{"timestamp":"...","level":"INFO","fields":{"message":"p2p listener bound","addr":"0.0.0.0:18444"},"target":"bitcoin_rs_p2p::service"}
```

Docker keeps at most five log files of 50 MB each for the node container.

## Stop cleanly

```sh
$ docker compose stop
```

Compose sends `SIGTERM` and waits for `NODE_STOP_GRACE_PERIOD` (default `5m`). The node runs the clean path from [Shutdown and upgrades](shutdown-and-upgrade.md). The log ends with these messages, shown here with their fields:

```
{"message": "published clean chainstate checkpoint", "generation": 1}
{"message": "saved fee-estimator history", "path": "/data/fee-estimator-history.dat", "bytes": 57965}
{"message": "prepared mempool snapshot", "transactions": 0, "bytes": 84, "elapsed_ms": "4"}
{"message": "bitcoin-rs node exited cleanly"}
```

The container exits with status `0`. If the grace period ends first, Docker sends `SIGKILL`. Then the next start replays from the durable head. The mempool starts empty, unless an older snapshot exists. The `5m` default is not measured on a mainnet node. After a stop, look for the `bitcoin-rs node exited cleanly` line. If it is missing, increase `NODE_STOP_GRACE_PERIOD`.

## Restart with the same data

```sh
$ docker compose up --detach
```

The node opens the checkpoint from the clean stop:

```
{"timestamp":"...","level":"INFO","fields":{"message":"restored chainstate checkpoint","height":0,"hash":"0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"},"target":"bitcoin_rs_node::state::open"}
```

`docker compose down` removes the containers and keeps the data volume `bitcoin-rs-regtest_data`.

> **Warning** `docker compose down --volumes` deletes the chain data. On mainnet, a new initial sync then takes days.

## Choose another network

Edit `.env`. Set `BITCOIN_RS_NETWORK`, `NODE_P2P_PORT`, and `NODE_RPC_PORT` to the values in the table in `.env.example`. Remove the `BITCOIN_RS_DNS_SEEDS_ENABLED=false` line, so that the node finds peers. To accept inbound peers, set `NODE_P2P_HOST_IP=0.0.0.0`.

Each network gets its own project and volume, for example `bitcoin-rs-signet` and `bitcoin-rs-signet_data`. Several networks can run on one host, because their ports differ. Read [Networks and the data directory](networks-and-data.md) and [Storage and memory](storage.md) before you start mainnet. Mainnet needs a large disk and several days for the initial sync.

## Change the node configuration

Add `BITCOIN_RS_*` lines to `.env`, for example `BITCOIN_RS_DBCACHE_MB=2048` or `BITCOIN_RS_TXINDEX=true`. The names follow the [configuration keys reference](../reference/config-keys.md). Then run `docker compose up --detach` again. Compose creates the container again with the new values.

## Metrics

Start the stack with the metrics file. Give the same `-f` list to every later command, including `stop` and `down`:

```sh
$ docker compose -f compose.yaml -f compose.metrics.yaml up --detach
```

The node serves metrics on port `9332` inside the Compose network only. Prometheus scrapes it and serves its own interface on `127.0.0.1:9090`. In the transcript run, the scrape target `http://bitcoin-rs:9332/metrics` was `up`, and Prometheus held 34 node series.

## Public Esplora and REST

Set the accepted `Host` values in `.env`, for example `BITCOIN_RS_PUBLIC_ALLOWED_HOSTS=127.0.0.1:8080`. Then start the stack with the public file:

```sh
$ docker compose -f compose.yaml -f compose.public.yaml up --detach
$ curl -s http://127.0.0.1:8080/api/blocks/tip/height
0
```

The public port serves the Esplora routes. REST is off by default, so `/rest/*` gets `404`. To turn it on, add `BITCOIN_RS_REST=true` to `.env`. JSON-RPC on the public port gets `404`, and a request with another `Host` header gets `403`. The port is on `127.0.0.1` by default. Put a TLS proxy in front of it. If the proxy runs on another host, set `NODE_PUBLIC_HOST_IP`. [REST and Esplora](../use/rest-esplora.md) describes the routes and the toggles.

## Back up the data

Stop the node cleanly first. A copy of a running node is no better than a copy after a crash.

```sh
$ docker compose stop
$ docker run --rm -v bitcoin-rs-regtest_data:/data:ro -v "$PWD":/backup debian:bookworm-slim \
  tar -C /data -czf /backup/bitcoin-rs-regtest-data.tgz .
$ docker compose up --detach
```

## Upgrade

1. Stop the node cleanly with `docker compose stop`, and look for the clean-exit line.
2. Back up the volume as shown above.
3. Read the schema epoch of the data:

   ```sh
   $ docker run --rm -v bitcoin-rs-regtest_data:/data:ro debian:bookworm-slim cat /data/CURRENT_SCHEMA
   6
   ```

4. Change the image. Set `NODE_IMAGE` to a new digest or version tag, or update the checkout and run `docker compose build`.
5. Start the node with `docker compose up --detach`.

If the new image uses a different schema epoch, the node refuses the data and leaves it unchanged. The log shows `CURRENT_SCHEMA is not the current datadir schema epoch`. The restart policy then starts the container again and again. Run `docker compose stop`, go back to the old image, and follow the conversion or resync procedure in [Shutdown and upgrades](shutdown-and-upgrade.md#upgrade-steps).

## Troubleshooting

| Symptom | Cause | Action |
| --- | --- | --- |
| `required variable ... is missing a value` | A required value in `.env` is empty. | Set the value that the message names. |
| `Cannot write to directory '/data'` | The volume does not belong to UID `10001`. A bind mount can cause this, and so can a `data-owner` service that did not run. | Give the directory to `10001:10001`, or use the named volume. |
| `Cannot obtain a lock on directory /data` | Another node uses the same volume. | Stop the other node. Do not delete `.lock`. |
| The container restarts again and again, and the log shows `CURRENT_SCHEMA is not the current datadir schema epoch` | The image uses a different schema epoch. | Stop the stack and go back to the old image. See [Upgrade](#upgrade). |
| No `bitcoin-rs node exited cleanly` line after a stop | The grace period ended before the clean path. | Increase `NODE_STOP_GRACE_PERIOD`. |
| A value in `.env` has no effect | The name is misspelled, or it is not a `BITCOIN_RS_*` name. | Compare the name with the configuration keys reference and the boot line. |

## Next

Run the node on a cluster: [Kubernetes with Helm](kubernetes.md).
