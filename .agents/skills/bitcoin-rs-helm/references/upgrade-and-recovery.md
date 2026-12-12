# Upgrade, backup, and recovery of a Helm node

In the commands, `<ns>` is the namespace and `<release>` is the Helm release. `<fullname>` is `<release>-bitcoin-rs`, or only `<release>` if the release name contains `bitcoin-rs`. With `fullnameOverride`, it is that value. Read it with `kubectl -n <ns> get statefulset -l app.kubernetes.io/instance=<release>`. The data claim is `data-<fullname>-0`. The operator guide has the same procedures: [Run on Kubernetes with Helm](https://gosuda.github.io/bitcoin-rs/run/kubernetes.html#upgrade) and [Shutdown and upgrades](https://gosuda.github.io/bitcoin-rs/run/shutdown-and-upgrade.html).

## Clean stop

If the node serves other systems, ask the operator before the stop.

```sh
kubectl -n <ns> logs --follow <fullname>-0 > stop.log &
follower=$!
kubectl -n <ns> scale statefulset <fullname> --replicas=0
kubectl -n <ns> wait --for=delete pod/<fullname>-0 --timeout 10m
wait "$follower"
grep -c 'bitcoin-rs node exited cleanly' stop.log
```

Check: the count is `1`. Without the clean-exit line, the next start replays from the durable head. The mempool starts empty, unless an older snapshot exists.

## Backup

Make a backup only after a clean stop. A snapshot of a running node is no better than a copy after a crash. Ask the operator how the cluster backs up volumes. If the storage driver supports it, use a `VolumeSnapshot` of the claim `data-<fullname>-0`. Record the name of the snapshot in your report.

## Read the schema epoch

Run this command after a clean stop. Set `IMAGE` to the current image of the node first:

```sh
IMAGE="$(kubectl -n <ns> get statefulset <fullname> -o jsonpath='{.spec.template.spec.containers[0].image}')"
```

Then read the marker:

```sh
kubectl -n <ns> run schema-check --rm --attach --quiet --restart=Never --image="$IMAGE" \
  --overrides='{"spec":{"securityContext":{"runAsUser":10001,"runAsGroup":10001},
  "containers":[{"name":"schema-check","image":"'"$IMAGE"'","command":["sh","-ec","if [ -f /data/CURRENT_SCHEMA ]; then cat /data/CURRENT_SCHEMA; else echo missing; fi"],
  "volumeMounts":[{"name":"data","mountPath":"/data","readOnly":true}]}],
  "volumes":[{"name":"data","persistentVolumeClaim":{"claimName":"data-<fullname>-0","readOnly":true}}]}}'
```

Check: the output is one number, for example `6`. If the output is `missing`, the datadir has no schema marker and is implicitly epoch 0. It needs a resync into a new volume; do not proceed to the upgrade.

## Upgrade

1. If the new version has release notes, read them.
2. Record the current revision with `helm history <release> -n <ns> --max 1`, for the rollback.
3. Stop the node cleanly, as above.
4. Make a backup, as above. If the operator declines the backup, record that in your report.
5. Read the schema epoch, as above.
6. Tell the operator the old image, the new image, and the schema epoch. Ask before you change the image.
7. Upgrade the release. The chart sets the replica count back to 1:

   ```sh
   helm upgrade <release> <chart> -n <ns> --reuse-values --set image.digest=sha256:<digest> --wait --timeout 15m
   ```

Check: `helm test <release> -n <ns>` passes, the log has `restored chainstate checkpoint`, and `getblockchaininfo` shows a `blocks` value that is not lower than before the upgrade.

## Rollback after a schema refusal

The pod is in `CrashLoopBackOff`, and the log shows `CURRENT_SCHEMA is not the current datadir schema epoch`. The node did not change the data.

1. Roll back to the revision that you recorded: `helm rollback <release> <revision> -n <ns>`. Do not add `--wait`.
2. A StatefulSet does not replace a pod that never became Ready. Tell the operator, then delete the failed pod without `--force`: `kubectl -n <ns> delete pod <fullname>-0`. The data stays in the claim.
3. Wait until the new pod with the old image is Ready: `kubectl -n <ns> wait --for=condition=Ready pod/<fullname>-0 --timeout 15m`.
4. Do the checks of the upgrade again.
5. Tell the operator that the new version needs a conversion or a resync into a new volume. Both need the operator's approval. The [datadir format policy](https://github.com/gosuda/bitcoin-rs/blob/main/docs/policies/db-migration.md) owns the procedure. Never convert or delete the old claim in place.

## Restore from a snapshot

Ask the operator before a restore, because it replaces the current data. The restore has these steps:

1. Run `helm uninstall <release> -n <ns>`.
2. Delete the old claim `data-<fullname>-0`.
3. Create a new claim with the same name. Its `dataSource` is the snapshot. Match `accessModes`, `storageClassName`, and size to the chart's `persistence` values:

   ```yaml
   apiVersion: v1
   kind: PersistentVolumeClaim
   metadata:
     name: data-<fullname>-0
     namespace: <ns>
   spec:
     accessModes: [ReadWriteOnce]
     storageClassName: <persistence.storageClassName>
     resources:
       requests:
         storage: <persistence.size>
     dataSource:
       apiGroup: snapshot.storage.k8s.io
       kind: VolumeSnapshot
       name: <snapshot-name>
   ```

   Omit `storageClassName` when the chart value is empty.
4. Run `helm install` with the same release name. The StatefulSet uses the new claim.

Check: the pod becomes `Ready`, and the log has `restored chainstate checkpoint`.
