#!/usr/bin/env bash
# Deployment checks for deploy/compose and deploy/helm, shared by CI, the
# image publish workflow, and local runs. Each stage uses its own Compose
# project, kind cluster, and kubeconfig, so it never touches an operator's
# .env, volumes, or kubectl context.
set -euo pipefail

cd "$(dirname "$0")/.."

usage() {
  echo "usage: $0 {lint|compose IMAGE|kind IMAGE}" >&2
  exit 2
}

chart=deploy/helm/bitcoin-rs
ci_values="$chart/ci/regtest-values.yaml"
clean_exit='bitcoin-rs node exited cleanly'
restored='restored chainstate checkpoint'

step() { echo "==> $*"; }
fail() { echo "FAILED: $*" >&2; exit 1; }

# Match on captured output, not with `cmd | grep -q`: under pipefail, grep -q
# can close the pipe early, and the writer then fails with SIGPIPE.
contains() { case "$1" in *"$2"*) return 0 ;; esac; return 1; }

rpc_request() {
  printf '{"jsonrpc":"1.0","id":"deploy-check","method":"%s","params":[]}' "$1"
}

random_secret() {
  od -An -N24 -tx1 /dev/urandom | tr -d ' \n'
}

expect_render_failure() {
  local label="$1"
  shift
  if helm template check "$chart" "$@" >/dev/null 2>&1; then
    fail "chart rendered with $label"
  fi
  step "refused: $label"
}

lint_stage() {
  local values
  for values in "$chart"/ci/*.yaml "$chart"/examples/*.yaml; do
    step "helm lint and kubeconform: $values"
    helm lint "$chart" --values "$values"
    helm template check "$chart" --values "$values" |
      kubeconform -strict -summary -skip ServiceMonitor
  done
  step "helm template and kubeconform: optional listeners"
  helm template check "$chart" --values "$ci_values" \
    --set metrics.enabled=true --set metrics.serviceMonitor.enabled=true \
    --set publicApi.enabled=true --set 'publicApi.allowedHosts={node.example}' \
    --set ingress.enabled=true --set 'ingress.hosts={node.example}' |
    kubeconform -strict -summary -skip ServiceMonitor
  expect_render_failure "no rpc.existingSecret" --set network=regtest --set persistence.size=1Gi
  expect_render_failure "an unknown network" --values "$ci_values" --set network=moon
  expect_render_failure "a chart-managed config key" --values "$ci_values" --set config.rpc_bind=0.0.0.0:1
  expect_render_failure "an Ingress without the public API" --values "$ci_values" --set ingress.enabled=true
}

compose_stage() {
  local rpc_port=28443 p2p_port=28444 password cid out started elapsed
  image="$1"
  dir="$(mktemp -d)"
  project="bitcoin-rs-check-$$"
  password="$(random_secret)"
  cp -R deploy/compose/. "$dir/"
  dc() {
    NODE_IMAGE="$image" docker compose --project-directory "$dir" -p "$project" \
      -f "$dir/compose.yaml" "$@"
  }
  # shellcheck disable=SC2329
  cleanup_compose() {
    dc logs --no-color >"$dir/node.log" 2>&1 || true
    [ "${1:-0}" -eq 0 ] || tail -n 50 "$dir/node.log" >&2 || true
    dc down --volumes --remove-orphans >/dev/null 2>&1 || true
    rm -rf "$dir"
  }
  trap 'cleanup_compose $?' EXIT

  step "compose: a missing password stops docker compose"
  sed -e "s/^NODE_RPC_PORT=.*/NODE_RPC_PORT=${rpc_port}/" \
    -e "s/^NODE_P2P_PORT=.*/NODE_P2P_PORT=${p2p_port}/" \
    deploy/compose/.env.example >"$dir/.env"
  if dc config --quiet >/dev/null 2>&1; then
    fail "docker compose accepted an empty BITCOIN_RS_RPC_PASSWORD"
  fi
  sed -i.bak "s/^BITCOIN_RS_RPC_PASSWORD=.*/BITCOIN_RS_RPC_PASSWORD=${password}/" "$dir/.env"

  step "compose: configuration files"
  dc config --quiet
  dc -f "$dir/compose.metrics.yaml" config --quiet
  BITCOIN_RS_PUBLIC_ALLOWED_HOSTS=node.example dc -f "$dir/compose.public.yaml" config --quiet

  step "compose: start and wait for health"
  dc up --detach --no-build --pull missing
  cid="$(dc ps --quiet bitcoin-rs)"
  wait_healthy "$cid"

  step "compose: RPC answers on loopback only"
  [ "$(dc port bitcoin-rs "$rpc_port")" = "127.0.0.1:${rpc_port}" ] ||
    fail "RPC is published on $(dc port bitcoin-rs "$rpc_port")"
  out="$(curl --fail --silent --show-error --user "operator:${password}" \
    --header 'content-type: application/json' --data "$(rpc_request getblockcount)" \
    "http://127.0.0.1:${rpc_port}/")"
  case "$out" in *'"result":0'*) ;; *) fail "unexpected getblockcount answer: $out" ;; esac

  step "compose: clean stop"
  started=$SECONDS
  dc stop
  elapsed=$((SECONDS - started))
  [ "$(docker inspect --format '{{.State.ExitCode}}' "$cid")" = "0" ] || fail "nonzero exit code"
  contains "$(dc logs --no-color bitcoin-rs)" "$clean_exit" || fail "no clean-exit log line"
  step "compose: stopped cleanly in ${elapsed}s"

  step "compose: restart opens the same chainstate"
  dc up --detach --no-build --pull missing
  wait_healthy "$cid"
  contains "$(dc logs --no-color bitcoin-rs)" "$restored" || fail "no checkpoint restore after restart"

  step "compose: down keeps the data volume"
  dc down
  docker volume inspect "${project}_data" >/dev/null || fail "the data volume is gone"

  step "compose: read CURRENT_SCHEMA and back up the stopped volume"
  out="$(docker run --rm -v "${project}_data:/data:ro" debian:bookworm-slim cat /data/CURRENT_SCHEMA)"
  case "$out" in ''|*[!0-9]*) fail "unexpected CURRENT_SCHEMA: $out" ;; esac
  docker run --rm -v "${project}_data:/data:ro" -v "$dir:/backup" debian:bookworm-slim \
    tar -C /data -czf /backup/data.tgz .
  contains "$(tar -tzf "$dir/data.tgz")" 'CURRENT_SCHEMA' || fail "the backup has no CURRENT_SCHEMA"
  step "compose: CURRENT_SCHEMA is $out, backup has $(tar -tzf "$dir/data.tgz" | wc -l | tr -d ' ') entries"
}

wait_healthy() {
  local cid="$1" status
  for _ in $(seq 1 120); do
    status="$(docker inspect --format '{{.State.Health.Status}}' "$cid")"
    [ "$status" = "healthy" ] && return 0
    [ "$(docker inspect --format '{{.State.Running}}' "$cid")" = "true" ] || fail "the container stopped"
    [ "$(docker inspect --format '{{.RestartCount}}' "$cid")" = "0" ] || fail "the container restarted"
    sleep 5
  done
  fail "the container did not become healthy"
}

kind_stage() {
  local release=check sts password uid out
  image="$1"
  dir="$(mktemp -d)"
  cluster="bitcoin-rs-check-$$"
  ns=bitcoin-rs-check
  sts="${release}-bitcoin-rs"
  pod="${sts}-0"
  password="$(random_secret)"
  export KUBECONFIG="$dir/kubeconfig"
  # shellcheck disable=SC2329
  cleanup_kind() {
    if [ "${1:-0}" -ne 0 ]; then
      kubectl -n "$ns" get pods,pvc,events >&2 2>/dev/null || true
      kubectl -n "$ns" logs "$pod" --tail 50 >&2 2>/dev/null || true
    fi
    kind delete cluster --name "$cluster" >/dev/null 2>&1 || true
    rm -rf "$dir"
  }
  trap 'cleanup_kind $?' EXIT

  step "kind: create cluster and load $image"
  kind create cluster --name "$cluster" --wait 180s
  kind load docker-image "$image" --name "$cluster"
  kubectl create namespace "$ns"
  kubectl -n "$ns" create secret generic bitcoin-rs-rpc \
    --from-literal=user=operator --from-literal=password="$password"

  step "kind: helm install"
  helm install "$release" "$chart" --namespace "$ns" --values "$ci_values" \
    --set image.repository="${image%:*}" --set image.tag="${image##*:}" \
    --set image.pullPolicy=Never --wait --timeout 10m
  helm test "$release" --namespace "$ns" --logs

  step "kind: security context and exposure"
  [ "$(kubectl -n "$ns" exec "$pod" -- id -u)" = "10001" ] || fail "the node does not run as UID 10001"
  step "kind: open-file limit in the pod: $(kubectl -n "$ns" exec "$pod" -- sh -c 'ulimit -n')"
  [ "$(kubectl -n "$ns" get svc "${sts}-rpc" -o jsonpath='{.spec.type}')" = "ClusterIP" ] ||
    fail "the RPC Service is not ClusterIP"
  if kubectl -n "$ns" run rpc-outsider --image="$image" --image-pull-policy=Never \
    --restart=Never --rm --attach --quiet --command -- \
    curl --silent --max-time 5 "http://${sts}-rpc:18443/" >/dev/null 2>&1; then
    fail "a pod without the rpc-client label reached RPC"
  fi

  step "kind: clean stop on pod deletion"
  uid="$(kubectl -n "$ns" get pod "$pod" -o jsonpath='{.metadata.uid}')"
  kubectl -n "$ns" logs --follow "$pod" >"$dir/first.log" 2>&1 &
  kubectl -n "$ns" delete pod "$pod" --wait=true
  wait || true
  grep -q "$clean_exit" "$dir/first.log" || fail "no clean-exit log line"

  step "kind: the new pod opens the same chainstate"
  kubectl -n "$ns" wait --for=condition=Ready "pod/$pod" --timeout 10m
  [ "$(kubectl -n "$ns" get pod "$pod" -o jsonpath='{.metadata.uid}')" != "$uid" ] || fail "the pod was not replaced"
  contains "$(kubectl -n "$ns" logs "$pod")" "$restored" || fail "no checkpoint restore after recreation"

  step "kind: a config change restarts the pod"
  uid="$(kubectl -n "$ns" get pod "$pod" -o jsonpath='{.metadata.uid}')"
  helm upgrade "$release" "$chart" --namespace "$ns" --reuse-values \
    --set config.dbcache_mb=64 --wait --timeout 10m
  kubectl -n "$ns" rollout status "statefulset/$sts" --timeout 10m
  [ "$(kubectl -n "$ns" get pod "$pod" -o jsonpath='{.metadata.uid}')" != "$uid" ] || fail "the pod was not restarted"
  contains "$(kubectl -n "$ns" logs "$pod")" 'dbcache_mb: 64' || fail "the new dbcache_mb is not in the boot line"

  step "kind: helm uninstall keeps the data volume"
  helm uninstall "$release" --namespace "$ns" --wait
  kubectl -n "$ns" get pvc "data-${pod}" >/dev/null || fail "the data volume claim is gone"

  step "kind: read CURRENT_SCHEMA from the stopped volume"
  out="$(kubectl -n "$ns" run schema-check --rm --attach --quiet --restart=Never \
    --image="$image" --image-pull-policy=Never --overrides="$(schema_check_overrides "data-${pod}" "$image")")"
  case "$out" in ''|*[!0-9]*) fail "unexpected CURRENT_SCHEMA: $out" ;; esac
  step "kind: CURRENT_SCHEMA is $out"
}

schema_check_overrides() {
  printf '{"spec":{"securityContext":{"runAsUser":10001,"runAsGroup":10001},"containers":[{"name":"schema-check","image":"%s","imagePullPolicy":"Never","command":["cat","/data/CURRENT_SCHEMA"],"volumeMounts":[{"name":"data","mountPath":"/data","readOnly":true}]}],"volumes":[{"name":"data","persistentVolumeClaim":{"claimName":"%s","readOnly":true}}]}}' "$2" "$1"
}

[[ $# -ge 1 ]] || usage
case "$1" in
  lint) [[ $# -eq 1 ]] || usage; lint_stage ;;
  compose) [[ $# -eq 2 ]] || usage; compose_stage "$2" ;;
  kind) [[ $# -eq 2 ]] || usage; kind_stage "$2" ;;
  *) usage ;;
esac
step "ok: $1"
