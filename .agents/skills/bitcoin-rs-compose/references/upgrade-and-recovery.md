# Upgrade, backup, and recovery of a Compose node

Run every command from `deploy/compose`. Replace `<network>` with the value of `BITCOIN_RS_NETWORK`. The volume is `bitcoin-rs-<network>_data`. The operator guide has the same procedures: [Run with Docker Compose](https://gosuda.github.io/bitcoin-rs/run/docker-compose.html#upgrade) and [Shutdown and upgrades](https://gosuda.github.io/bitcoin-rs/run/shutdown-and-upgrade.html).

## Clean stop

```sh
docker compose stop
docker inspect --format '{{.State.ExitCode}}' "$(docker compose ps --all --quiet bitcoin-rs)"
docker compose logs bitcoin-rs | grep -c 'bitcoin-rs node exited cleanly'
```

Check: the exit code is `0`, and the count is `1` or more. If the node serves other systems, ask the operator before the stop. Without the clean-exit line, the next start replays from the durable head. The mempool starts empty, unless an older snapshot exists.

## Backup

Make a backup only after a clean stop. A copy of a running node is no better than a copy after a crash.

```sh
docker run --rm -v bitcoin-rs-<network>_data:/data:ro -v "$PWD":/backup debian:bookworm-slim \
  tar -C /data -czf /backup/bitcoin-rs-<network>-data.tgz .
```

Check: `tar -tzf bitcoin-rs-<network>-data.tgz | grep -c CURRENT_SCHEMA` prints `1`. Do not commit the archive. On `mainnet` the archive is large, so ask the operator where to put it.

## Upgrade

1. If the new version has release notes, read them.
2. Stop the node cleanly, as above.
3. Make a backup, as above. If the operator declines the backup, record that in your report.
4. Read the schema epoch of the data:

   ```sh
   docker run --rm -v bitcoin-rs-<network>_data:/data:ro debian:bookworm-slim cat /data/CURRENT_SCHEMA
   ```

5. Record the current `NODE_IMAGE` value, or the current commit of the checkout, for the rollback.
6. Tell the operator the old image, the new image, and the schema epoch. Ask before you change the image.
7. Change the image. Set `NODE_IMAGE` to the new digest or version tag. For a local build, update the checkout and run `docker compose build`.
8. Start the node with `docker compose up --detach`.

Check: the node becomes `(healthy)`, the log has `restored chainstate checkpoint`, and `getblockchaininfo` shows a `blocks` value that is not lower than before the upgrade.

## Rollback after a schema refusal

The log shows `CURRENT_SCHEMA is not the current datadir schema epoch`, and the restart policy starts the container again and again. The node did not change the data.

1. Stop the stack with `docker compose stop`.
2. Set `NODE_IMAGE` back to the value that you recorded, or check out the old commit and run `docker compose build`.
3. Start the node with `docker compose up --detach`, and do the checks of the upgrade again.
4. Tell the operator that the new version needs a conversion or a resync into a new volume. Both need the operator's approval. The [datadir format policy](https://github.com/gosuda/bitcoin-rs/blob/main/docs/policies/db-migration.md) owns the procedure. Never convert or delete the old volume in place.

## Restore from a backup

Ask the operator before a restore, because it replaces the current data. The volume needs free space for one more copy of the data.

```sh
docker compose stop &&
docker run --rm -v bitcoin-rs-<network>_data:/data -v "$PWD":/backup:ro debian:bookworm-slim sh -euc '
  test ! -e /data/.restore
  test ! -e /data/.old
  mkdir /data/.restore /data/.old
  tar -C /data/.restore -xzf /backup/bitcoin-rs-<network>-data.tgz
  test -s /data/.restore/CURRENT_SCHEMA
  find /data -mindepth 1 -maxdepth 1 ! -name .restore ! -name .old -exec mv -t /data/.old {} +
  find /data/.restore -mindepth 1 -maxdepth 1 -exec mv -t /data {} +
  rmdir /data/.restore
  rm -rf /data/.old
  chown -R 10001:10001 /data' &&
docker compose up --detach
```

The `&&` chain starts the node only if the stop and the restore succeed. The restore moves the current data into `/data/.old`, and it deletes `/data/.old` only after all restored files are in place. If `/data/.restore` or `/data/.old` exists from an earlier attempt, the restore stops at once and changes nothing.

If the restore fails, keep the node stopped and report the error to the operator. Do not delete `/data/.restore` or `/data/.old`, because one of them can hold the only copy of the current data. The operator decides how to continue.

Check: the node becomes `(healthy)`, and the log has `restored chainstate checkpoint`.
