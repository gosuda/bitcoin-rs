#!/usr/bin/env bash
set -euo pipefail

dir=.
if [ "${1:-}" = "-C" ]; then
  dir="${2:?-C needs a directory}"
  shift 2
fi
method="${1:?usage: rpc.sh [-C DIR] METHOD [PARAMS_JSON]}"
params="${2:-[]}"

case "$method" in
  *[!A-Za-z0-9_]*) echo "rpc.sh: METHOD must be letters, digits, and underscores" >&2; exit 2 ;;
esac
case "$params" in
  \[*\]) ;;
  *) echo "rpc.sh: PARAMS_JSON must be a JSON array, for example '[\"<hash>\"]'" >&2; exit 2 ;;
esac

# shellcheck disable=SC2016
inner='
port="${BITCOIN_RS_RPC_BIND##*:}"
auth="$(printf "%s:%s" "$BITCOIN_RS_RPC_USER" "$BITCOIN_RS_RPC_PASSWORD" | base64 | tr -d "\n")"
printf "header = \"Authorization: Basic %s\"\n" "$auth" |
  curl --silent --show-error --fail-with-body --max-time 60 --config - \
    --header "content-type: application/json" \
    --data "{\"jsonrpc\":\"1.0\",\"id\":\"skill\",\"method\":\"$1\",\"params\":$2}" \
    "http://127.0.0.1:${port}/"
rc=$?
echo
exit "$rc"
'

cd "$dir"
exec docker compose exec -T bitcoin-rs sh -c "$inner" rpc "$method" "$params"
