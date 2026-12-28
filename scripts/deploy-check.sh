#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

usage() {
  echo "usage: $0 {lint|compose IMAGE|kind IMAGE}" >&2
  exit 2
}

chart=deploy/helm/bitcoin-rs
ci_values="$chart/ci/regtest-values.yaml"
kubeconform_schemas="$PWD/deploy/kubeconform-schemas"
kubeconform_version=1.33.0
clean_exit='bitcoin-rs node exited cleanly'
booting='bitcoin-rs node booting'
helper_image='debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e'
marker_address='bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080'

step() { echo "==> $*"; }
fail() { echo "FAILED: $*" >&2; exit 1; }

contains() { case "$1" in *"$2"*) return 0 ;; esac; return 1; }

now_s() { printf '%s' "$SECONDS"; }

wait_for_log_text() {
  local file="$1" text="$2" budget="$3" deadline
  deadline=$(( $(now_s) + budget ))
  while [ "$(now_s)" -lt "$deadline" ]; do
    if contains "$(cat "$file" 2>/dev/null || true)" "$text"; then
      return 0
    fi
    sleep 1
  done
  contains "$(cat "$file" 2>/dev/null || true)" "$text"
}

rpc_request() {
  rpc_request_params "$1" '[]'
}

rpc_request_params() {
  printf '{"jsonrpc":"1.0","id":"deploy-check","method":"%s","params":%s}' "$1" "$2"
}

rpc_result() {
  python3 -c '
import json, sys
try:
    data = json.load(sys.stdin)
except Exception:
    sys.exit(1)
if not isinstance(data, dict) or data.get("error") is not None or "result" not in data:
    sys.exit(1)
result = data["result"]
if isinstance(result, (dict, list)):
    print(json.dumps(result, separators=(",", ":")))
else:
    print(result)
'
}

marker_from_block_json() {
  python3 -c '
import json, re, sys
try:
    data = json.load(sys.stdin)
except Exception:
    sys.exit(1)
if isinstance(data, dict) and data.get("error") is not None:
    sys.exit(1)
result = data
if isinstance(data, dict) and "result" in data:
    result = data["result"]
if not isinstance(result, dict):
    sys.exit(1)
try:
    height = result["height"]
    block_hash = result["hash"]
    tx = result["tx"][0]
    txid = tx["txid"]
    vout = tx["vout"][0]
    address = vout["scriptPubKey"]["address"]
    value = vout["value"]
except Exception:
    sys.exit(1)
if isinstance(height, bool) or not isinstance(height, int) or height < 1:
    sys.exit(1)
if not isinstance(block_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", block_hash):
    sys.exit(1)
if not isinstance(txid, str) or not re.fullmatch(r"[0-9a-f]{64}", txid):
    sys.exit(1)
if not isinstance(address, str) or not address:
    sys.exit(1)
if isinstance(value, bool) or not isinstance(value, (int, float)) or not value > 0:
    sys.exit(1)
try:
    value_sats = round(value * 100000000)
except Exception:
    sys.exit(1)
print(f"{block_hash}|{txid}|{address}|{value_sats}")
'
}

require_marker_match() {
  local expected="$1" actual="$2" label="$3"
  [ -n "$actual" ] || fail "$label: no chain marker"
  [ "$actual" = "$expected" ] || fail "$label: chain marker differs: expected $expected, got $actual"
}

rpc_scalar() {
  local transport="$1" payload="$2"
  "$transport" "$payload" | rpc_result
}

capture_chain_marker() {
  local transport="$1" hash="${2:-}" marker block_hash txid coin_address value_sats
  if [ -z "$hash" ]; then
    hash="$(rpc_scalar "$transport" "$(rpc_request getbestblockhash)")" || fail "cannot read chain tip"
  fi
  marker="$("$transport" "$(rpc_request_params getblock "[\"$hash\",2]")" | marker_from_block_json)" ||
    fail "cannot read marker block $hash"
  IFS='|' read -r block_hash txid coin_address value_sats <<<"$marker"
  [ "$block_hash" = "$hash" ] || fail "marker block hash differs from $hash"
  "$transport" "$(rpc_request_params gettxout "[\"$txid\",0,false]")" |
    python3 -c '
import json, sys
from decimal import Decimal

block_hash, address, sats = sys.argv[1:]
try:
    reply = json.load(sys.stdin, parse_float=Decimal)
except ValueError:
    sys.exit(1)
if not isinstance(reply, dict) or reply.get("error") is not None:
    sys.exit(1)
coin = reply.get("result")
if not isinstance(coin, dict):
    sys.exit(1)
script = coin.get("scriptPubKey")
confirmations = coin.get("confirmations")
value = coin.get("value")
if (coin.get("bestblock") != block_hash or coin.get("coinbase") is not True
        or type(confirmations) is not int or confirmations != 1
        or not isinstance(script, dict) or script.get("address") != address
        or type(value) not in (int, Decimal) or value != Decimal(sats).scaleb(-8)):
    sys.exit(1)
' "$hash" "$coin_address" "$value_sats" || fail "gettxout $txid:0: missing, spent or inconsistent coinbase output"
  printf '%s\n' "$marker"
}

mine_chain_marker() {
  local transport="$1" genesis hash marker
  [ "$(rpc_scalar "$transport" "$(rpc_request getblockcount)")" = "0" ] || fail "chain is not at genesis height"
  rpc_scalar "$transport" "$(rpc_request_params generatetoaddress "[1,\"$marker_address\"]")" >/dev/null
  genesis="$(rpc_scalar "$transport" "$(rpc_request_params getblockhash '[0]')")"
  hash="$(rpc_scalar "$transport" "$(rpc_request_params getblockhash '[1]')")"
  if [ -z "$hash" ] || [ "$hash" = "$genesis" ]; then
    fail "mining did not advance beyond genesis"
  fi
  marker="$(capture_chain_marker "$transport" "$hash")" || return 1
  [ "$(printf '%s' "$marker" | cut -d'|' -f3)" = "$marker_address" ] || fail "mined marker address differs: $marker"
  printf '%s\n' "$marker"
}

volume_digest() {
  local digest
  digest="$(docker run --rm -v "$1:/data:ro" "$helper_image" \
    bash -o pipefail -c 'tar --sort=name -C /data -cf - . | sha256sum')" ||
    fail "cannot digest volume $1"
  printf '%s\n' "${digest%% *}"
}

volume_is_owned() {
  local name="$1" token="$2" labels
  [ -n "$token" ] || return 1
  labels="$(docker volume inspect --format \
    '{{with index .Labels "com.docker.compose.project"}}{{.}}{{end}}|{{with index .Labels "bitcoin-rs-check.owner"}}{{.}}{{end}}|{{with index .Labels "bitcoin-rs-check.role"}}{{.}}{{end}}' \
    "$name")" || return 1
  case "$name" in
    "${token}_data") [ "$labels" = "${token}||" ] ;;
    "${token}_restore-"?*) [ "$labels" = "|${token}|restore" ] ;;
    *) return 1 ;;
  esac
}

remove_owned_volume() {
  if volume_is_owned "$1" "$2"; then
    docker volume rm "$1"
  else
    step "keep volume $1: ownership not confirmed"
  fi
}

unique_volume_name() {
  local prefix="$1" suffix="${2:-}" candidate secret _
  for _ in {1..10}; do
    secret="$(random_secret)"
    candidate="${prefix}-${secret:0:16}"
    if ! docker volume inspect "${candidate}${suffix}" >/dev/null 2>&1; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  fail "no unused volume name for prefix $prefix"
}

free_ports() {
  python3 -c '
import socket
a = socket.socket()
b = socket.socket()
a.bind(("127.0.0.1", 0))
b.bind(("127.0.0.1", 0))
print(a.getsockname()[1], b.getsockname()[1])
a.close()
b.close()
'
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
  dir="$(mktemp -d)"
  trap '[ -d "${dir:-/nonexistent}" ] && rm -rf -- "${dir:?mktemp dir unset}" || true' EXIT
  printf '"rpc\134u005fpassword" = "x"\n' >"$dir/escaped-key.toml"
  printf 'note = """\n"rpc_password" = "text in a string"\n"""\n' >"$dir/multi-line.toml"
  for values in "$chart"/ci/*.yaml "$chart"/examples/*.yaml; do
    step "helm lint and kubeconform: $values"
    helm lint "$chart" --values "$values"
    helm template check "$chart" --values "$values" |
      kubeconform -strict -summary -skip ServiceMonitor -schema-location "$kubeconform_schemas" -kubernetes-version "$kubeconform_version"
  done
  step "helm template and kubeconform: optional listeners"
  helm template check "$chart" --values "$ci_values" \
    --set metrics.enabled=true --set metrics.serviceMonitor.enabled=true \
    --set publicApi.enabled=true --set 'publicApi.allowedHosts={node.example}' \
    --set ingress.enabled=true --set 'ingress.hosts={node.example}' |
    kubeconform -strict -summary -skip ServiceMonitor -schema-location "$kubeconform_schemas" -kubernetes-version "$kubeconform_version"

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
  local rpc_port p2p_port ports password cid out started elapsed marker original_digest
  image="$1"
  dir="$(mktemp -d)"
  restore_volume=
  project="$(unique_volume_name "bitcoin-rs-check-$$" _data)"
  ports="$(free_ports)"
  read -r rpc_port p2p_port <<<"$ports"
  case "$rpc_port" in ''|*[!0-9]*) fail "unexpected free RPC port: $rpc_port" ;; esac
  case "$p2p_port" in ''|*[!0-9]*) fail "unexpected free P2P port: $p2p_port" ;; esac
  password="$(random_secret)"
  cp -R deploy/compose/. "$dir/"
  dc() {
    NODE_IMAGE="$image" docker compose --project-directory "$dir" -p "$project" \
      -f "$dir/compose.yaml" "$@"
  }
  compose_rpc() {
    curl --fail --silent --show-error --connect-timeout 5 --max-time 15 --user "operator:${password}" \
      --header 'content-type: application/json' --data "$1" \
      "http://127.0.0.1:${rpc_port}/"
  }
  # shellcheck disable=SC2329
  cleanup_compose() {
    dc logs --no-color >"$dir/node.log" 2>&1 || true
    [ "${1:-0}" -eq 0 ] || tail -n 50 "$dir/node.log" >&2 || true
    dc down --remove-orphans >/dev/null 2>&1 || true
    if [ -f "$dir/compose.restore.yaml" ]; then
      dc -f "$dir/compose.restore.yaml" down --remove-orphans >/dev/null 2>&1 || true
    fi
    if [ -n "${restore_volume:-}" ]; then
      remove_owned_volume "$restore_volume" "$project" || true
    fi
    remove_owned_volume "${project}_data" "$project" || true
    [ -d "${dir:-/nonexistent}" ] && rm -rf -- "${dir:?mktemp dir unset}" || true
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
  wait_healthy "$cid" 0

  step "compose: RPC answers on loopback only"
  [ "$(dc port bitcoin-rs "$rpc_port")" = "127.0.0.1:${rpc_port}" ] ||
    fail "RPC is published on $(dc port bitcoin-rs "$rpc_port")"
  out="$(compose_rpc "$(rpc_request getblockcount)")"
  case "$out" in *'"result":0'*) ;; *) fail "unexpected getblockcount answer: $out" ;; esac
  marker="$(mine_chain_marker compose_rpc)"
  step "compose: marker $marker"

  step "compose: clean stop"
  started=$SECONDS
  dc stop
  elapsed=$((SECONDS - started))
  [ "$(docker inspect --format '{{.State.ExitCode}}' "$cid")" = "0" ] || fail "nonzero exit code"
  contains "$(dc logs --no-color bitcoin-rs)" "$clean_exit" || fail "no clean-exit log line"
  step "compose: stopped cleanly in ${elapsed}s"

  step "compose: clean start reopens the same chain"
  dc up --detach --no-build --pull missing
  cid="$(dc ps --quiet bitcoin-rs)"
  [ -n "$cid" ] || fail "no container ID after clean start"
  wait_healthy "$cid" 0
  require_marker_match "$marker" "$(capture_chain_marker compose_rpc)" "compose after clean stop/start"

  step "compose: down keeps the data volume"
  dc down
  volume_is_owned "${project}_data" "$project" || fail "cannot confirm ownership of the stopped data volume"

  step "compose: read CURRENT_SCHEMA and back up the stopped volume"
  original_digest="$(volume_digest "${project}_data")"
  [ -n "$original_digest" ] || fail "empty digest for the stopped data volume"
  out="$(docker run --rm -v "${project}_data:/data:ro" "$helper_image" cat /data/CURRENT_SCHEMA)"
  case "$out" in ''|*[!0-9]*) fail "unexpected CURRENT_SCHEMA: $out" ;; esac
  docker run --rm -v "${project}_data:/data:ro" -v "$dir:/backup" "$helper_image" \
    tar -C /data -czf /backup/data.tgz .
  contains "$(tar -tzf "$dir/data.tgz")" 'CURRENT_SCHEMA' || fail "the backup has no CURRENT_SCHEMA"
  restore_volume="$(unique_volume_name "${project}_restore")"
  docker volume create --label "bitcoin-rs-check.owner=${project}" --label bitcoin-rs-check.role=restore "$restore_volume"
  volume_is_owned "$restore_volume" "$project" || fail "cannot confirm ownership of the restore volume"
  docker run --rm -v "$restore_volume:/data" -v "$dir:/backup:ro" "$helper_image" tar -C /data -xzf /backup/data.tgz
  [ "$(volume_digest "$restore_volume")" = "$original_digest" ] || fail "restored volume digest differs from the original: $original_digest"
  cat >"$dir/compose.restore.yaml" <<EOF
volumes:
  data:
    external: true
    name: $restore_volume
EOF
  dc -f "$dir/compose.restore.yaml" up --detach --no-build --pull missing
  cid="$(dc -f "$dir/compose.restore.yaml" ps --quiet bitcoin-rs)"
  [ -n "$cid" ] || fail "no container ID after archive restore"
  wait_healthy "$cid" 0
  require_marker_match "$marker" "$(capture_chain_marker compose_rpc)" "compose after archive restore"
  dc -f "$dir/compose.restore.yaml" down
  [ "$(volume_digest "${project}_data")" = "$original_digest" ] || fail "original volume digest changed during archive restore: $original_digest"
  step "compose: CURRENT_SCHEMA is $out, backup has $(tar -tzf "$dir/data.tgz" | wc -l | tr -d ' ') entries, original digest $original_digest"
}

container_snapshot() {
  local cid="$1"
  docker inspect --format '{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}|{{.RestartCount}}|{{.State.Running}}' "$cid"
}

parse_container_snapshot() {
  local snapshot="$1" expected_restarts="${2:-0}"
  IFS='|' read -r status health restarts running <<<"$snapshot"
  case "$restarts" in
    ''|*[!0-9]*) fail "unexpected restart count: $restarts" ;;
  esac
  [ "$restarts" = "$expected_restarts" ] ||
    fail "unexpected restart count: $restarts (expected $expected_restarts)"
  [ "$running" = "true" ] ||
    fail "the container stopped (status=$status, health=$health, running=$running)"
}

wait_healthy() {
  local cid="$1" expected="${2:-0}" poll="${DEPLOY_CHECK_POLL_SECONDS:-5}" snapshot _
  case "$poll" in
    ''|*[!0-9]*) fail "unexpected DEPLOY_CHECK_POLL_SECONDS: $poll" ;;
  esac
  for _ in $(seq 1 120); do
    snapshot="$(container_snapshot "$cid")"
    parse_container_snapshot "$snapshot" "$expected"
    [ "$(printf '%s' "$snapshot" | cut -d'|' -f2)" = "healthy" ] && return 0
    sleep "$poll"
  done
  fail "the container did not become healthy"
}

kind_stage() {
  local release=check sts password uid out marker suffix clusters existing
  image="$1"
  dir="$(mktemp -d)"
  delete_cluster=0
  suffix="$(random_secret | cut -c1-16)"
  cluster="bitcoin-rs-check-$suffix"
  ns="bitcoin-rs-check-$suffix"
  sts="${release}-bitcoin-rs"
  pod="${sts}-0"
  password="$(random_secret)"
  export KUBECONFIG="$dir/kubeconfig"
  kind_rpc() {
    kubectl -n "$ns" exec "$pod" -- curl --fail --silent --show-error --connect-timeout 5 --max-time 15 --user "operator:${password}" --header 'content-type: application/json' --data "$1" http://127.0.0.1:18443/
  }
  # shellcheck disable=SC2329
  cleanup_kind() {
    if [ "${1:-0}" -ne 0 ]; then
      kubectl -n "$ns" get pods,pvc,events >&2 2>/dev/null || true
      kubectl -n "$ns" logs "$pod" --tail 50 >&2 2>/dev/null || true
    fi
    if [ "${delete_cluster:-0}" = "1" ]; then
      kind delete cluster --name "$cluster" >/dev/null 2>&1 || true
    fi
    [ -d "${dir:-/nonexistent}" ] && rm -rf -- "${dir:?mktemp dir unset}" || true
  }
  trap 'cleanup_kind $?' EXIT

  step "kind: create cluster and load $image"
  clusters="$(kind get clusters)" || fail "cannot list existing kind clusters"
  while IFS= read -r existing; do
    [ "$existing" != "$cluster" ] || fail "kind cluster $cluster already exists"
  done <<<"$clusters"
  trap 'exit 130' INT
  trap 'exit 143' TERM
  delete_cluster=1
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

  step "kind: mine one unique marker block"
  marker="$(mine_chain_marker kind_rpc)"
  step "kind: marker $marker"

  step "kind: security context and exposure"
  [ "$(kubectl -n "$ns" exec "$pod" -- id -u)" = "10001" ] || fail "the node does not run as UID 10001"
  step "kind: open-file limit in the pod: $(kubectl -n "$ns" exec "$pod" -- sh -c 'ulimit -n')"
  [ "$(kubectl -n "$ns" get svc "${sts}-rpc" -o jsonpath='{.spec.type}')" = "ClusterIP" ] ||
    fail "the RPC Service is not ClusterIP"
  out="$(kubectl -n "$ns" get endpointslices -l "kubernetes.io/service-name=${sts}-rpc" \
    -o jsonpath='{range .items[*].endpoints[*]}{.targetRef.name}{"\n"}{end}')"
  [ "$out" = "$pod" ] || fail "the RPC Service routes to more than the node pod: $out"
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
  wait_for_log_text "$dir/first.log" "$booting" 300 || fail "the log stream did not attach"
  kubectl -n "$ns" delete pod "$pod" --wait=true
  wait "$follower" || true
  contains "$(cat "$dir/first.log")" "$clean_exit" || fail "no clean-exit log line"

  step "kind: the new pod opens the same chainstate"
  wait_new_pod "$uid"
  kubectl -n "$ns" wait --for=condition=Ready "pod/$pod" --timeout 10m
  require_marker_match "$marker" "$(capture_chain_marker kind_rpc)" "kind after pod replacement"

  step "kind: a config change restarts the pod"
  uid="$(kubectl -n "$ns" get pod "$pod" -o jsonpath='{.metadata.uid}')"
  helm upgrade "$release" "$chart" --namespace "$ns" --reuse-values \
    --set config.dbcache_mb=64 --wait --timeout 10m
  kubectl -n "$ns" rollout status "statefulset/$sts" --timeout 10m
  [ "$(kubectl -n "$ns" get pod "$pod" -o jsonpath='{.metadata.uid}')" != "$uid" ] || fail "the pod was not restarted"
  contains "$(kubectl -n "$ns" logs "$pod")" 'dbcache_mb: 64' || fail "the new dbcache_mb is not in the boot line"
  require_marker_match "$marker" "$(capture_chain_marker kind_rpc)" "kind after config restart"

  step "kind: helm uninstall keeps the data volume"
  helm uninstall "$release" --namespace "$ns" --wait
  kubectl -n "$ns" wait --for=delete "pod/$pod" --timeout 10m
  kubectl -n "$ns" get pvc "data-${pod}" >/dev/null || fail "the data volume claim is gone"

  step "kind: read CURRENT_SCHEMA from the stopped volume"
  out="$(run_pod schema-check --image="$image" --overrides="$(schema_check_overrides "data-${pod}" "$image")")"
  case "$out" in ''|*[!0-9]*) fail "unexpected CURRENT_SCHEMA: $out" ;; esac
  step "kind: CURRENT_SCHEMA is $out"
}

run_pod() {
  local name="$1" phase=""
  shift
  kubectl -n "$ns" run "$name" --restart=Never --image-pull-policy=Never "$@" >/dev/null
  local deadline=$(( $(now_s) + 300 ))
  while [ "$(now_s)" -lt "$deadline" ]; do
    phase="$(kubectl -n "$ns" get pod "$name" -o jsonpath='{.status.phase}' 2>/dev/null || true)"
    case "$phase" in Succeeded | Failed) break ;; esac
    sleep 1
  done
  kubectl -n "$ns" logs "$name"
  kubectl -n "$ns" delete pod "$name" --wait=true >/dev/null
  [ "$phase" = Succeeded ] || fail "pod $name ended in phase ${phase:-unknown}"
}

wait_new_pod() {
  local now
  local deadline=$(( $(now_s) + 300 ))
  while [ "$(now_s)" -lt "$deadline" ]; do
    now="$(kubectl -n "$ns" get pod "$pod" -o jsonpath='{.metadata.uid}' 2>/dev/null || true)"
    [ -n "$now" ] && [ "$now" != "$1" ] && return 0
    sleep 1
  done
  fail "the StatefulSet did not create the pod again"
}

schema_check_overrides() {
  printf '{"spec":{"securityContext":{"runAsUser":10001,"runAsGroup":10001},"containers":[{"name":"schema-check","image":"%s","imagePullPolicy":"Never","command":["cat","/data/CURRENT_SCHEMA"],"volumeMounts":[{"name":"data","mountPath":"/data","readOnly":true}]}],"volumes":[{"name":"data","persistentVolumeClaim":{"claimName":"%s","readOnly":true}}]}}' "$2" "$1"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  [[ $# -ge 1 ]] || usage
  case "$1" in
    lint) [[ $# -eq 1 ]] || usage; lint_stage ;;
    compose) [[ $# -eq 2 ]] || usage; compose_stage "$2" ;;
    kind) [[ $# -eq 2 ]] || usage; kind_stage "$2" ;;
    *) usage ;;
  esac
  step "ok: $1"
fi
