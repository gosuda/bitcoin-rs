#!/usr/bin/env bash
set -euo pipefail

usage() { echo "usage: rpc.sh -n NAMESPACE -r RELEASE METHOD [PARAMS_JSON]" >&2; exit 2; }

ns="" release=""
while getopts n:r: opt; do
  case "$opt" in
    n) ns="$OPTARG" ;;
    r) release="$OPTARG" ;;
    *) usage ;;
  esac
done
shift $((OPTIND - 1))
[ -n "$ns" ] && [ -n "$release" ] && [ $# -ge 1 ] || usage
method="$1"
params="${2:-[]}"

case "$method" in
  ""|*[!A-Za-z0-9_]*) echo "rpc.sh: METHOD must be letters, digits, and underscores" >&2; exit 2 ;;
esac
case "$params" in
  \[*\]) ;;
  *) echo "rpc.sh: PARAMS_JSON must be a JSON array, for example '[\"<hash>\"]'" >&2; exit 2 ;;
esac

selector="app.kubernetes.io/instance=${release}"
sts="$(kubectl -n "$ns" get statefulset -l "$selector" -o jsonpath='{.items[*].metadata.name}')"
sts="${sts%% *}"
[ -n "$sts" ] || { echo "rpc.sh: no StatefulSet for release $release in $ns" >&2; exit 1; }
port="$(kubectl -n "$ns" get service -l "${selector},app.kubernetes.io/component=rpc" \
  -o jsonpath='{.items[*].spec.ports[?(@.name=="rpc")].port}')"
port="${port%% *}"
[ -n "$port" ] || { echo "rpc.sh: no RPC Service for release $release in $ns" >&2; exit 1; }

# shellcheck disable=SC2016
inner='
auth="$(printf "%s:%s" "$BITCOIN_RS_RPC_USER" "$BITCOIN_RS_RPC_PASSWORD" | base64 | tr -d "\n")"
printf "header = \"Authorization: Basic %s\"\n" "$auth" |
  curl --silent --show-error --fail-with-body --max-time 60 --config - \
    --header "content-type: application/json" \
    --data "{\"jsonrpc\":\"1.0\",\"id\":\"skill\",\"method\":\"$1\",\"params\":$2}" \
    "http://127.0.0.1:$3/"
rc=$?
echo
exit "$rc"
'

exec kubectl -n "$ns" exec "${sts}-0" -c bitcoin-rs -- sh -c "$inner" rpc "$method" "$params" "$port"
