# Run on Kubernetes with Helm

The Helm chart in [`deploy/helm/bitcoin-rs`](https://github.com/gosuda/bitcoin-rs/tree/main/deploy/helm/bitcoin-rs) runs one node as a `StatefulSet` with one replica and one `ReadWriteOnce` volume. The node allows only one process per data directory, so the chart has no replica count. This chapter installs a regtest node, then covers configuration, access, probes, stops, upgrades, backups, and removal.

`scripts/deploy-check.sh kind IMAGE` runs the commands of this chapter on a kind cluster: install, `helm test`, pod replacement, a configuration change, uninstall, and the schema read. CI runs it with Helm 4.3.2 and kind 0.33.0 for changes to the chart.

## What you need

- A Kubernetes cluster with a `StorageClass` that provides `ReadWriteOnce` volumes. Volume expansion helps, because the chain grows.
- Helm 3.17 or later. The chart uses the `fromToml` function, which Helm 3.17 added.
- An image that the cluster can pull. The repository publishes `ghcr.io/gosuda/bitcoin-rs`. A push to `main` publishes the tags `edge` and `sha-<commit>`, and a version tag `vX.Y.Z` publishes `X.Y.Z`, `X.Y`, and `latest`. Pin a digest or a full version tag in a deployment, not `edge` or `latest`. [Install](install.md#docker) describes the image.

The chart's default image tag is its `appVersion`. Until that version is published, set `image.tag` to a `sha-<commit>` tag or set `image.digest`.

## Install a regtest node

Create a namespace and the RPC credentials. The chart never creates a credential:

```sh
$ kubectl create namespace bitcoin-rs
$ kubectl -n bitcoin-rs create secret generic bitcoin-rs-rpc \
  --from-literal=user=operator \
  --from-literal=password="$(openssl rand -hex 32)"
```

Install the chart from a checkout with the regtest values file:

```sh
$ helm install node deploy/helm/bitcoin-rs --namespace bitcoin-rs \
  --values deploy/helm/bitcoin-rs/ci/regtest-values.yaml \
  --set image.tag=sha-<commit> --wait
$ helm test node --namespace bitcoin-rs --logs
```

The published chart is `oci://ghcr.io/gosuda/charts/bitcoin-rs`. Give `--version` to install it in place of the checkout path. `helm test` calls `getblockchaininfo` through the RPC Service and prints the chain, for example `"chain":"regtest"`.

Three values have no default, and the chart refuses to render without them:

| Value | Meaning |
| --- | --- |
| `network` | `mainnet`, `testnet3`, `testnet4`, `signet`, or `regtest`. It also selects the default P2P and RPC ports. |
| `rpc.existingSecret` | The Secret with the RPC user and password. |
| `persistence.size` | The size of the data volume. |

Without `rpc.existingSecret`, the error is:

```
Error: values don't meet the specifications of the schema(s) in the following chart(s):
bitcoin-rs:
- at '/rpc/existingSecret': minLength: got 0, want 1
```

[`values.schema.json`](https://github.com/gosuda/bitcoin-rs/blob/main/deploy/helm/bitcoin-rs/values.schema.json) describes every value.

## What the chart creates

| Object | Name for release `node` | Purpose |
| --- | --- | --- |
| `StatefulSet` | `node-bitcoin-rs` | One pod, `node-bitcoin-rs-0`, with the volume claim `data-node-bitcoin-rs-0`. |
| `ConfigMap` | `node-bitcoin-rs` | The TOML file that `--config` reads. |
| `Service` | `node-bitcoin-rs-rpc` | RPC and the optional metrics port. Always `ClusterIP`. |
| `Service` | `node-bitcoin-rs-p2p` | P2P. `ClusterIP` unless `service.p2p.type` changes it. |
| `Service` | `node-bitcoin-rs-headless` | The governing Service of the `StatefulSet`. |
| `NetworkPolicy` | `node-bitcoin-rs` | RPC only from labeled pods. P2P and the public API stay open. |

The pod runs as UID and GID `10001` with a read-only root file system. It sets `enableServiceLinks: false`. Without that, Kubernetes adds variables such as `BITCOIN_RS_RPC_PORT` to the container. Those names fall into the node's `BITCOIN_RS_*` configuration namespace.

## Configure the node

`config` is a map of flat [configuration keys](../reference/config-keys.md). The chart writes it to the TOML file, and the node refuses unknown keys at startup. The chart sets the network, the data directory, and every listener itself, so it refuses those keys in `config`. For example, `config.rpc_bind` fails with `at '/config/rpc_bind': false schema`.

`config.validation_engine` defaults to `kernel`, the engine that the image selects. Use `extraConfigToml` for structured keys, and `extraArgs` for command-line flags. Command-line flags override every other configuration layer.

A change to `config` changes a checksum annotation on the pod, so `helm upgrade` replaces the pod. Read the resolved configuration in the boot line:

```sh
$ kubectl -n bitcoin-rs logs node-bitcoin-rs-0 | grep 'bitcoin-rs node booting'
```

## Reach RPC

RPC stays inside the cluster. From your machine, forward the port:

```sh
$ kubectl -n bitcoin-rs port-forward svc/node-bitcoin-rs-rpc 18443:18443
```

The `NetworkPolicy` admits RPC only from pods with the label `bitcoin-rs/rpc-client: node-bitcoin-rs`. Add that label to each client pod. The policy has an effect only with a network plugin that enforces `NetworkPolicy`.

The node reads the RPC credentials only at startup. After a change to the Secret, restart the pod: `kubectl -n bitcoin-rs rollout restart statefulset node-bitcoin-rs`.

> **Warning** RPC uses HTTP Basic authentication without encryption. Do not expose the RPC Service outside the cluster.

## Probes

The readiness probe runs `getblockchaininfo` with the credentials. Ready means that RPC answers. It does not mean that the initial sync is complete. A client that needs a synced node reads `initialblockdownload` from `getblockchaininfo`.

The chart sets no liveness or startup probe by default. The node binds RPC only after storage recovery and the startup verification ([Startup](../how/startup.md)), and that can take a long time. A restart during that time kills the clean path and starts the recovery again. If you add a probe with `livenessProbe` or `startupProbe`, give it a long failure budget.

## Stop and replace the pod

Kubernetes sends `SIGTERM` and waits for `terminationGracePeriodSeconds` (default `300`). The node runs the clean path from [Shutdown and upgrades](shutdown-and-upgrade.md), and the log ends with `bitcoin-rs node exited cleanly`. The `300` seconds are not measured on a mainnet node. The log of a deleted pod is gone with the pod, so follow it during the stop:

```sh
$ kubectl -n bitcoin-rs logs --follow node-bitcoin-rs-0 &
$ kubectl -n bitcoin-rs delete pod node-bitcoin-rs-0
```

The `StatefulSet` creates the pod again, and the node logs `restored chainstate checkpoint`.

An OOM kill, a node failure, or the end of the grace period is an abrupt stop. The next start replays from the durable head. The mempool starts empty, unless an older snapshot exists.

## Resources and storage

`dbcache_mb` is a cache budget, not a memory cap. Block staging has its own budget of 512 MiB, and the mempool and the index caches also use memory. [Storage and memory](storage.md) explains the budgets. Set the memory limit above their sum, because an OOM kill skips the clean path.

[`examples/mainnet-values.yaml`](https://github.com/gosuda/bitcoin-rs/blob/main/deploy/helm/bitcoin-rs/examples/mainnet-values.yaml) and [`examples/signet-values.yaml`](https://github.com/gosuda/bitcoin-rs/blob/main/deploy/helm/bitcoin-rs/examples/signet-values.yaml) are starting points. Their volume sizes and resources are not measured. Pruning does not work with the transaction, script, or compact-filter index. A node with an index needs a full-size volume.

Kubernetes has no per-pod open-file limit. The pod gets the default of the container runtime. Read it with:

```sh
$ kubectl -n bitcoin-rs exec node-bitcoin-rs-0 -- sh -c 'ulimit -n'
```

## Upgrade

1. Choose the new image by digest. Record the current image and the current revision, for a rollback:

   ```sh
   $ IMAGE="$(kubectl -n bitcoin-rs get statefulset node-bitcoin-rs \
     -o jsonpath='{.spec.template.spec.containers[0].image}')"
   $ helm history node --namespace bitcoin-rs --max 1
   ```

2. Stop the node cleanly. `kubectl scale` returns before the pod stops, so wait until the pod is gone, and look for `bitcoin-rs node exited cleanly` in the log:

   ```sh
   $ kubectl -n bitcoin-rs logs --follow node-bitcoin-rs-0 > stop.log &
   $ kubectl -n bitcoin-rs scale statefulset node-bitcoin-rs --replicas=0
   $ kubectl -n bitcoin-rs wait --for=delete pod/node-bitcoin-rs-0 --timeout=10m
   $ wait; grep -c 'bitcoin-rs node exited cleanly' stop.log
   1
   ```

3. Snapshot the volume. If your storage driver supports it, use a `VolumeSnapshot`.
4. Read the schema epoch from the stopped volume. The command uses the current image in `IMAGE`:

   ```sh
   $ kubectl -n bitcoin-rs run schema-check --rm --attach --quiet --restart=Never \
     --image="$IMAGE" --overrides='{"spec":{"securityContext":{"runAsUser":10001,"runAsGroup":10001},
     "containers":[{"name":"schema-check","image":"'"$IMAGE"'","command":["cat","/data/CURRENT_SCHEMA"],
     "volumeMounts":[{"name":"data","mountPath":"/data","readOnly":true}]}],
     "volumes":[{"name":"data","persistentVolumeClaim":{"claimName":"data-node-bitcoin-rs-0","readOnly":true}}]}}'
   ```

5. Upgrade the release. The `StatefulSet` in the chart sets the replica count back to 1:

   ```sh
   $ helm upgrade node deploy/helm/bitcoin-rs --namespace bitcoin-rs --reuse-values \
     --set image.digest=sha256:<digest> --wait
   ```

If the new image uses a different schema epoch, the node refuses the data and leaves it unchanged. The log shows `CURRENT_SCHEMA is not the current datadir schema epoch`, and the pod goes into `CrashLoopBackOff`. To go back to the old image:

1. Run `helm rollback node <revision> --namespace bitcoin-rs` with the revision from step 1. Do not add `--wait`.
2. A `StatefulSet` does not replace a pod that never became Ready. Delete the failed pod without `--force`: `kubectl -n bitcoin-rs delete pod node-bitcoin-rs-0`.
3. The new pod uses the old image. Wait until it is Ready.

Then convert the data offline into a new volume, or resync into a new volume, as [Shutdown and upgrades](shutdown-and-upgrade.md#upgrade-steps) describes.

## Back up and restore

Take a snapshot only after a clean stop: scale the `StatefulSet` to 0, and wait until the pod is gone, as in [Upgrade](#upgrade). A snapshot of a running node is no better than a copy after a crash. To restore, create the claim from the snapshot before you install the release. The `StatefulSet` then uses the existing claim. The claim name is `data-<fullname>-0`. `<fullname>` is `<release>-bitcoin-rs`, or only `<release>` if the release name contains `bitcoin-rs`. For the release `node`, the claim is `data-node-bitcoin-rs-0`.

## Uninstall

```sh
$ helm uninstall node --namespace bitcoin-rs
```

The volume claim `data-node-bitcoin-rs-0` stays. A new install with the same release name uses it again.

> **Warning** `kubectl delete pvc data-node-bitcoin-rs-0` deletes the chain data. On mainnet, a new initial sync then takes days.

## Metrics and the public API

`metrics.enabled=true` adds `--metrics-bind` and a `metrics` port on the RPC Service. `metrics.serviceMonitor.enabled=true` adds a `ServiceMonitor` for the Prometheus Operator. The metrics endpoint has no authentication. To let Prometheus scrape it through the `NetworkPolicy`, add its namespace or pods to `networkPolicy.metricsFrom`, for example:

```yaml
networkPolicy:
  metricsFrom:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: monitoring
```

`publicApi.enabled=true` adds a second listener and Service for public reads. It serves the Esplora routes. REST is off by default, so set `config.rest: true` for the `/rest/*` routes. The RPC listener then serves JSON-RPC only. Set `publicApi.allowedHosts` to the host names of your Ingress. `ingress.enabled=true` adds an Ingress for the public Service and needs `publicApi.enabled=true`.

## Troubleshooting

| Symptom | Cause | Action |
| --- | --- | --- |
| `helm install` fails with a schema error | A required value is missing, or `config` has a key that the chart owns. | Set the value that the error names, or remove the key from `config`. |
| The pod waits in `CreateContainerConfigError` | The RPC Secret or its keys do not exist. | Create the Secret with the keys in `rpc.userKey` and `rpc.passwordKey`. |
| `CrashLoopBackOff`, and the log shows `CURRENT_SCHEMA is not the current datadir schema epoch` | The image uses a different schema epoch. | Run `helm rollback`. See [Upgrade](#upgrade). |
| The pod exits at startup with an unknown-key error | A key in `config` is not a configuration key. | Correct the key. |
| `OOMKilled` in the pod status | The memory limit is too low. | Raise the limit. Expect a replay at the next start. |
| No `bitcoin-rs node exited cleanly` line after a stop | The grace period ended before the clean path. | Raise `terminationGracePeriodSeconds`. |

## Next

Use the public surfaces: [RPC](../use/rpc.md).
