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
booting='bitcoin-rs node booting'
# The helper image of deploy/compose/compose.yaml, pinned by digest.
helper_image='debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e'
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
  # TOML cases go in files, because --set-string treats a backslash as an escape.
  # dir is global, as in the other stages, so the EXIT trap can still read it.
  dir="$(mktemp -d)"
  trap 'rm -rf "$dir"' EXIT
  # \134 is a backslash: the key is "rpc\u005fpassword", an escaped rpc_password.
  printf '"rpc\134u005fpassword" = "x"\n' >"$dir/escaped-key.toml"
  printf 'note = """\n"rpc_password" = "text in a string"\n"""\n' >"$dir/multi-line.toml"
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

  step "helm template: object names for a release name of 53 characters"
  out="$(helm template "$(printf 'r%.0s' $(seq 1 53))" "$chart" --values "$ci_values" \
    --set metrics.enabled=true --set publicApi.enabled=true)"
  out="$(awk '/^metadata:/ { m = 1; next } m && /^  name:/ { if (length($2) > 63) print $2; m = 0 }' <<<"$out")"
  [ -z "$out" ] || fail "object names longer than 63 characters: $out"
  expect_render_failure "no rpc.existingSecret" --set network=regtest --set persistence.size=1Gi
  expect_render_failure "an unknown network" --values "$ci_values" --set network=moon
  expect_render_failure "a chart-managed config key" --values "$ci_values" --set config.rpc_bind=0.0.0.0:1
  expect_render_failure "an Ingress without the public API" --values "$ci_values" --set ingress.enabled=true
  expect_render_failure "an Ingress without hosts" --values "$ci_values" \
    --set publicApi.enabled=true --set ingress.enabled=true
  expect_render_failure "RPC credentials in extraConfigToml" --values "$ci_values" \
    --set-string 'extraConfigToml=rpc_password = "x"'
  expect_render_failure "an escaped quoted key in extraConfigToml" --values "$ci_values" \
    --set-file extraConfigToml="$dir/escaped-key.toml"
  expect_render_failure "extraConfigToml that is not TOML" --values "$ci_values" \
    --set-string 'extraConfigToml=a = = 1'
  expect_render_failure "a key in both config and extraConfigToml" --values "$ci_values" \
    --set-string 'extraConfigToml=validation_engine = "native"'
  step "helm template: a multi-line string in extraConfigToml"
  helm template check "$chart" --values "$ci_values" --show-only templates/configmap.yaml \
    --set-file extraConfigToml="$dir/multi-line.toml" >/dev/null
  expect_render_failure "a config key that is not a bare key" --values "$ci_values" \
    --set-json 'config={"\"rpc_password\"":"x"}'
  expect_render_failure "a structured value in a config list" --values "$ci_values" --set 'config.connect[0].a=b'
  expect_render_failure "two listeners on one port" --values "$ci_values" \
    --set metrics.enabled=true --set metrics.port=18443
  expect_render_failure "a privileged port" --values "$ci_values" --set ports.rpc=80
  expect_render_failure "a volume size that is not a quantity" --values "$ci_values" --set 'persistence.size=10 GB'
  expect_render_failure "an unknown value" --values "$ci_values" --set metrics.enabeld=true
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
  out="$(docker run --rm -v "${project}_data:/data:ro" "$helper_image" cat /data/CURRENT_SCHEMA)"
  case "$out" in ''|*[!0-9]*) fail "unexpected CURRENT_SCHEMA: $out" ;; esac
  docker run --rm -v "${project}_data:/data:ro" -v "$dir:/backup" "$helper_image" \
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
  out="$(kubectl -n "$ns" get endpointslices -l "kubernetes.io/service-name=${sts}-rpc" \
    -o jsonpath='{range .items[*].endpoints[*]}{.targetRef.name}{"\n"}{end}')"
  [ "$out" = "$pod" ] || fail "the RPC Service routes to more than the node pod: $out"
  # The probe prints curl's exit code. Only a refused connection (7) or a
  # timeout (28) counts as blocked; a DNS failure or a missing curl fails.
  out="$(run_pod rpc-outsider --image="$image" --command -- sh -c \
    "curl --silent --output /dev/null --max-time 5 http://${sts}-rpc:18443/; echo curl_exit=\$?")"
  code="$(sed -n 's/^curl_exit=//p' <<<"$out")"
  case "$code" in
    0) fail "a pod without the rpc-client label reached RPC" ;;
    7 | 28) step "kind: RPC refused a pod without the rpc-client label (curl exit $code)" ;;
    *) fail "the outsider probe did not test RPC ingress: $out" ;;
  esac

  step "kind: clean stop on pod deletion"
  uid="$(kubectl -n "$ns" get pod "$pod" -o jsonpath='{.metadata.uid}')"
  kubectl -n "$ns" logs --follow "$pod" >"$dir/first.log" 2>&1 &
  follower=$!
  # The stream prints the existing log first. Wait for it, so that the
  # stream is attached before the pod stops.
  for _ in $(seq 1 30); do contains "$(cat "$dir/first.log")" "$booting" && break; sleep 1; done
  contains "$(cat "$dir/first.log")" "$booting" || fail "the log stream did not attach"
  kubectl -n "$ns" delete pod "$pod" --wait=true
  wait "$follower" || true
  contains "$(cat "$dir/first.log")" "$clean_exit" || fail "no clean-exit log line"

  step "kind: the new pod opens the same chainstate"
  wait_new_pod "$uid"
  kubectl -n "$ns" wait --for=condition=Ready "pod/$pod" --timeout 10m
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
  # The uninstall deletes the pod in the background. Wait until the node is
  # stopped before the volume is read.
  kubectl -n "$ns" wait --for=delete "pod/$pod" --timeout 10m
  kubectl -n "$ns" get pvc "data-${pod}" >/dev/null || fail "the data volume claim is gone"

  step "kind: read CURRENT_SCHEMA from the stopped volume"
  out="$(run_pod schema-check --image="$image" --overrides="$(schema_check_overrides "data-${pod}" "$image")")"
  case "$out" in ''|*[!0-9]*) fail "unexpected CURRENT_SCHEMA: $out" ;; esac
  step "kind: CURRENT_SCHEMA is $out"
}

# Run a one-off pod to completion and print its log once. "kubectl run
# --attach" can fall back to log streaming and print the output twice.
run_pod() {
  local name="$1" phase=""
  shift
  kubectl -n "$ns" run "$name" --restart=Never --image-pull-policy=Never "$@" >/dev/null
  for _ in $(seq 1 120); do
    phase="$(kubectl -n "$ns" get pod "$name" -o jsonpath='{.status.phase}')"
    case "$phase" in Succeeded | Failed) break ;; esac
    sleep 1
  done
  kubectl -n "$ns" logs "$name"
  kubectl -n "$ns" delete pod "$name" --wait=true >/dev/null
  [ "$phase" = Succeeded ] || fail "pod $name ended in phase ${phase:-unknown}"
}

# Wait until the StatefulSet creates the pod again, with a UID other than $1.
wait_new_pod() {
  local now
  for _ in $(seq 1 120); do
    now="$(kubectl -n "$ns" get pod "$pod" -o jsonpath='{.metadata.uid}' 2>/dev/null || true)"
    [ -n "$now" ] && [ "$now" != "$1" ] && return 0
    sleep 1
  done
  fail "the StatefulSet did not create the pod again"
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
