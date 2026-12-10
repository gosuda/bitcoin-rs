---
name: bitcoin-rs-helm
description: Deploy and operate a bitcoin-rs Bitcoin full node on Kubernetes with the Helm chart in deploy/helm/bitcoin-rs of the gosuda/bitcoin-rs repository, or oci://ghcr.io/gosuda/charts/bitcoin-rs. Use it to install, check, stop, back up, upgrade, or uninstall a bitcoin-rs node on a Kubernetes cluster with Helm. Also use it to roll back or troubleshoot such a node, or to call its RPC. For Docker Compose, use the bitcoin-rs-compose skill.
license: Apache-2.0
compatibility: Needs kubectl, Helm 3.17 or later, openssl, a Kubernetes cluster with a ReadWriteOnce StorageClass, and a checkout of github.com/gosuda/bitcoin-rs or access to ghcr.io. The scripts need bash.
---

# bitcoin-rs on Kubernetes with Helm

This skill runs one bitcoin-rs node with the Helm chart in `deploy/helm/bitcoin-rs`. It gives the order of the steps, the check after each step, and the actions that need the operator's approval. The operator guide explains the chart and its values: [Run on Kubernetes with Helm](https://gosuda.github.io/bitcoin-rs/run/kubernetes.html). In a checkout, the guide is `docs/book/src/run/kubernetes.md`, and `values.schema.json` describes every value.

## Safety rules

Ask the operator, and wait for a clear yes, before you do one of these actions:

- Install a node on `mainnet`. The initial sync takes days and uses a large amount of disk and bandwidth.
- Make RPC, metrics, or the public API reachable from outside the cluster. This includes a `LoadBalancer` or `NodePort` for these ports, an Ingress, and `networkPolicy.enabled=false`.
- Delete a PersistentVolumeClaim, a PersistentVolume, or a namespace that holds one.
- Scale a node in service to 0, or restart it.
- Change the image to one with a different schema epoch, or run `tools/storage-convert`.

Never do these actions:

- Write the RPC password into a values file, a tracked file, a log, a command that you show, or your reply. The password goes only into a Kubernetes Secret. Do not print the Secret.
- Read the `.cookie` file to reach RPC from outside the node.
- Delete `.lock` to start a second node on the same volume, or set two releases to one claim.
- Stop the pod with `kubectl delete pod --force --grace-period=0`, or set `terminationGracePeriodSeconds` to a short time.
- Deploy with the `latest` or `edge` tag.
- Tell the operator that the node is production-ready. The project does not make that claim.

Each step ends with a check. Report the result to the operator with its evidence: the command and the relevant output line. If a check fails, stop and read [references/troubleshooting.md](references/troubleshooting.md).

`<skill>` is the absolute path of this skill's directory, for example `<checkout>/.agents/skills/bitcoin-rs-helm`.

In the commands, `<ns>` is the namespace, `<release>` is the Helm release name, and `<fullname>` is `<release>-bitcoin-rs`. If the release name contains `bitcoin-rs`, `<fullname>` is the release name.

## 1. Choose the network

Use `regtest` for a first run or a test. If the operator names another network, use that network. For `mainnet`, apply the safety rules. The value `network` also selects the default ports:

| Network | P2P port | RPC port |
| --- | --- | --- |
| `mainnet` | 8333 | 8332 |
| `testnet3` | 18333 | 18332 |
| `testnet4` | 48333 | 48332 |
| `signet` | 38333 | 38332 |
| `regtest` | 18444 | 18443 |

## 2. Run the preflight checks

Make sure that these conditions are true:

1. `kubectl config current-context` names the cluster that the operator wants. If you are not sure, ask.
2. `helm version` shows v3.17 or later. The chart uses the `fromToml` function, which Helm 3.17 added.
3. `kubectl get storageclass` shows a class that provides `ReadWriteOnce` volumes. Without a default class, set `persistence.storageClassName`.
4. `kubectl auth can-i create statefulsets -n <ns>` and `kubectl auth can-i create secrets -n <ns>` print `yes`.
5. `helm list -n <ns>` shows no release of this chart. If one exists, the node is already deployed. Operate it, and do not install again.
6. For `signet` and `mainnet`, compare the volume size with [Storage and memory](https://gosuda.github.io/bitcoin-rs/run/storage.html), and the node resources with the requests of the chart.

The `NetworkPolicy` of the chart has an effect only with a network plugin that enforces it. If you cannot find out, tell the operator.

## 3. Choose the image

Use the published image, pinned by digest. Find the digest of a `sha-<commit>` or version tag:

```sh
docker buildx imagetools inspect ghcr.io/gosuda/bitcoin-rs:sha-<commit> --format '{{.Manifest.Digest}}'
gh attestation verify oci://ghcr.io/gosuda/bitcoin-rs@sha256:<digest> -R gosuda/bitcoin-rs
```

The chart's default tag is its `appVersion`. Until that version is published, set `image.digest`. If the cluster cannot pull from `ghcr.io`, tell the operator. A kind cluster can load a local build with `kind load docker-image`. Other clusters need a registry that the operator chooses.

## 4. Create the Secret and the values file

Create the namespace and the Secret. The password never appears on the screen:

```sh
kubectl create namespace <ns>
kubectl -n <ns> create secret generic bitcoin-rs-rpc \
  --from-literal=user=operator --from-literal=password="$(openssl rand -hex 32)"
```

Write a values file without credentials, for example `values-<release>.yaml`:

```yaml
network: regtest
rpc:
  existingSecret: bitcoin-rs-rpc
persistence:
  size: 1Gi
image:
  digest: sha256:<digest>
config:
  dns_seeds_enabled: false   # regtest only
```

Add `config` keys only from the [configuration keys reference](https://gosuda.github.io/bitcoin-rs/reference/config-keys.html). The chart refuses the keys that it sets itself, such as `rpc_bind` and `network`. The node refuses unknown keys at startup.

Check: `helm template <release> <chart> -n <ns> -f values-<release>.yaml >/dev/null` succeeds, and `grep -i password values-<release>.yaml` finds nothing. `<chart>` is `deploy/helm/bitcoin-rs` in a checkout, or `oci://ghcr.io/gosuda/charts/bitcoin-rs --version <version>`.

## 5. Install the node and check it

```sh
helm install <release> <chart> -n <ns> -f values-<release>.yaml --wait --timeout 15m
helm test <release> -n <ns> --logs
```

Then make sure that these conditions are true:

1. `helm test` passes, and its log shows the intended chain.
2. `<skill>/scripts/rpc.sh -n <ns> -r <release> getblockchaininfo` prints a `chain` value for the intended network: `main`, `test`, `testnet4`, `signet`, or `regtest`.
3. `kubectl -n <ns> logs <fullname>-0 | grep 'bitcoin-rs node booting'` shows the intended network and keys. The line shows the password as `<redacted>`.
4. `kubectl -n <ns> get svc <fullname>-rpc -o jsonpath='{.spec.type}'` prints `ClusterIP`.

Ready means that RPC answers. It does not mean that the initial sync is complete.

## 6. Operate the node

| Task | Command | Check |
| --- | --- | --- |
| Status | `<skill>/scripts/rpc.sh -n <ns> -r <release> getblockchaininfo` | `blocks`, `headers`, and `initialblockdownload` |
| Logs | `kubectl -n <ns> logs <fullname>-0 --tail 200` | One JSON object per line |
| Clean stop | `kubectl -n <ns> scale statefulset <fullname> --replicas=0`, then `kubectl -n <ns> wait --for=delete pod/<fullname>-0 --timeout=10m` | Follow the log during the stop: it ends with `bitcoin-rs node exited cleanly` |
| Start again | `kubectl -n <ns> scale statefulset <fullname> --replicas=1` | The log line `restored chainstate checkpoint` |
| Change a value | `helm upgrade <release> <chart> -n <ns> --reuse-values --set <key>=<value> --wait` | The pod restarts, and the boot line shows the new value |
| New RPC credentials | Change the Secret, then `kubectl -n <ns> rollout restart statefulset <fullname>` | The node reads the Secret only at startup. A restart of a node in service needs approval |
| Uninstall | `helm uninstall <release> -n <ns>` | The claim `data-<fullname>-0` stays |

`rpc.sh -n <ns> -r <release> <method> ['<params>']` calls one RPC method. `<params>` is a JSON array, and the default is `[]`. The script reads the credentials inside the pod and gives them to `curl` on standard input. They are thus not in a command line, in the output, or in the shell history. The exit status is nonzero if the call fails.

The log of a stopped pod is gone with the pod. Before a stop, start `kubectl -n <ns> logs --follow <fullname>-0` to capture the clean-exit line.

For metrics, set `metrics.enabled=true`, and add the Prometheus namespace or pods to `networkPolicy.metricsFrom`. The public API (`publicApi.enabled=true`) serves the Esplora routes. REST needs `config.rest: true`. For a backup, an upgrade, or a rollback, read [references/upgrade-and-recovery.md](references/upgrade-and-recovery.md).

## 7. RPC from another computer

Keep the RPC Service on `ClusterIP`. Give the operator a port forward:

```sh
kubectl -n <ns> port-forward svc/<fullname>-rpc <rpc-port>:<rpc-port>
```

Tell the operator that RPC uses HTTP Basic authentication without encryption. A client pod in the cluster needs the label `bitcoin-rs/rpc-client: <fullname>`. Any other exposure needs the operator's approval. The operator reads the password from the Secret, not from your reply.

## 8. Troubleshoot

Read the error text in `kubectl -n <ns> logs <fullname>-0`, in `kubectl -n <ns> describe pod <fullname>-0`, or in the output of the failed command. Then find the cause and the action in [references/troubleshooting.md](references/troubleshooting.md).
