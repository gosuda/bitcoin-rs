#!/usr/bin/env bash
# Runner for Bitcoin Core v31.1 functional tests against the bitcoin-rs node.
#
# Usage:
#   tools/core-functional/run.sh [options] [test ...]
#
# Options:
#   --jobs N           parallel tests (default 4)
#   --timeout SECS     per-test timeout (default 300)
#   --results-dir DIR  parent dir for per-attempt report dirs (default target/core-functional/results)
#                      chain cache: DIR/cache/<SHA-256 of node binary>
#   --dest DIR         extraction dir (default target/core-functional/core-v31.1;
#                      create it first with fetch-core-tests.sh)
#   --list             print the clean-candidate test names and exit
#
# Environment:
#   BITCOIN_RS_BIN     (required) path to the bitcoin-rs node binary
#   BITCOIN_RS_EXTRA_ARGS  (optional) extra bitcoin-rs flags, appended verbatim
#                      by the wrapper after translation
#
# Exit codes: 0 no failures (even if all skip), 1 any FAIL, 2 usage/environment error, or the
# exit code from create_cache.py if cache setup fails.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

DEST="${REPO_ROOT}/target/core-functional/core-v31.1"
RESULTS_DIR=""
JOBS=4
TIMEOUT=300
TESTS=()

while [[ $# -gt 0 ]]; do
    case "$1" in
        --jobs) JOBS="$2"; shift 2 ;;
        --timeout) TIMEOUT="$2"; shift 2 ;;
        --results-dir) RESULTS_DIR="$2"; shift 2 ;;
        --dest) DEST="$2"; shift 2 ;;
        --list) sed '/^#/d;/^$/d' "${SCRIPT_DIR}/tests/clean-candidates.txt"; exit 0 ;;
        -h|--help) sed -n '1d; /^#/!q; p' "${BASH_SOURCE[0]}"; exit 0 ;;
        -*) echo "run.sh: unknown option: $1" >&2; exit 2 ;;
        *) TESTS+=("$1"); shift ;;
    esac
done

if [[ ${#TESTS[@]} -eq 0 ]]; then
    mapfile -t TESTS < <(sed '/^#/d;/^$/d' "${SCRIPT_DIR}/tests/clean-candidates.txt")
fi

if [[ -z "${RESULTS_DIR}" ]]; then
    RESULTS_DIR="${REPO_ROOT}/target/core-functional/results"
fi
mkdir -p "${RESULTS_DIR}"

exec python3 "${SCRIPT_DIR}/bin/runner.py" \
    --wrapper \
    --tests "${TESTS[@]}" \
    --dest "${DEST}" \
    --template "${SCRIPT_DIR}/config.ini" \
    --results-dir "${RESULTS_DIR}" \
    --jobs "${JOBS}" \
    --timeout "${TIMEOUT}" \
    --required-file "${SCRIPT_DIR}/tests/required-candidates.txt"
