# Troubleshooting a Helm node

Find the error text in `kubectl -n <ns> logs <fullname>-0`, in `kubectl -n <ns> logs <fullname>-0 --previous` after a restart, in `kubectl -n <ns> describe pod <fullname>-0`, or in the output of the failed command. Each log line is one JSON object, and the text is in `fields.message` or in an error field. Do the action, then do the check of the step that failed again.

| Error text or symptom | Cause | Action |
| --- | --- | --- |
| `values don't meet the specifications of the schema` with `at '/rpc/existingSecret'`, `'/network'`, or `'/persistence/size'` | A required value is missing or not valid. | Set the value that the message names. |
| `at '/config/<key>': false schema` | `config` has a key that the chart sets itself. | Remove the key. Use the chart value for it, for example `ports.rpc` or `metrics.enabled`. |
| `config.<key>: put structured values in extraConfigToml` | A `config` value is a map or another structured value. | Move the key to `extraConfigToml` as TOML text. |
| `ingress.enabled needs publicApi.enabled` | The Ingress serves only the public API. | Set `publicApi.enabled=true` with `publicApi.allowedHosts`, or turn the Ingress off. Ask before any exposure. |
| Pod status `CreateContainerConfigError`, with `secret "<name>" not found` or `couldn't find key` | The RPC Secret or one of its keys does not exist. | Create the Secret with the keys in `rpc.userKey` and `rpc.passwordKey` (default `user` and `password`). |
| Pod status `Pending`, and the claim `data-<fullname>-0` is `Pending` | No StorageClass can provide the volume. | Set `persistence.storageClassName` to a class from `kubectl get storageclass`. |
| Pod status `ErrImagePull` or `ImagePullBackOff` | The cluster cannot pull the image, or the digest or tag does not exist. | Make sure that the reference exists. If the package is not public, tell the operator. |
| `Cannot write to directory '/data'; check permissions.` | The volume does not allow writes by UID `10001`. Some storage drivers ignore `fsGroup`. | Tell the operator. An init container that runs `chown` needs root, so ask before you add one. |
| `Cannot obtain a lock on directory /data. bitcoin-rs is probably already running.` | Another process uses the same volume. | Find the other pod with `kubectl get pods -A -o wide` and stop it cleanly. Never delete `.lock`. |
| `failed to parse TOML config` with `unknown field` | A key in `config` or `extraConfigToml` is not a configuration key. | Correct or remove the key. The message lists the valid keys. |
| `RPC password must not use the publicly known legacy default` | The password in the Secret is `bitcoin-rs`. | Replace the Secret with a generated password, then restart the pod. |
| `CrashLoopBackOff`, and the log shows `CURRENT_SCHEMA is not the current datadir schema epoch` | The image uses a different schema epoch than the data. The data is not changed. | Follow the rollback in [upgrade-and-recovery.md](upgrade-and-recovery.md). Ask the operator before a conversion or a resync. |
| `OOMKilled` in `kubectl describe pod` | The memory limit is lower than the node needs. | Raise `resources.limits.memory`, or lower `config.dbcache_mb`. The next start replays from the durable head. The mempool starts empty, unless an older snapshot exists. |
| No `bitcoin-rs node exited cleanly` line after a stop | The grace period ended before the clean path ended, or the pod was force-deleted. | Raise `terminationGracePeriodSeconds`. Never use `--force --grace-period=0`. |
| The pod is `Running` but not `Ready` for a long time, and the log shows recovery or replay | Recovery after an abrupt stop is in progress. RPC binds only after it ends. | Wait, and read the log. Do not delete the pod, because a restart starts the recovery again. If you added a liveness or startup probe, give it a longer failure budget. |
| `helm test` fails with `Could not resolve host` | Cluster DNS does not work. | Look at the DNS pods in `kube-system`. This is a cluster problem, not a node problem. Tell the operator. |
| `helm test` fails with a timeout, and the NetworkPolicy is on | The network plugin blocks the test pod, or the pod has no `bitcoin-rs/rpc-client` label. | Compare the labels of the test pod with the policy in `kubectl -n <ns> get networkpolicy <fullname> -o yaml`. |
| `getblockchaininfo` shows `initialblockdownload: true` for a long time | The initial sync is in progress. On `mainnet` it takes days. | Report `blocks`, `headers`, and `verificationprogress` to the operator. This is not an error. |

If no row matches, report the error text, the pod events, and the last 50 log lines to the operator. Remove the password from anything that you report.
