#!/usr/bin/env bash
set -euo pipefail

usage() {
  printf '%s\n' 'Usage: scripts/ci-ibd.sh check|smoke|measure [BASELINE_JSON]'
}

if [[ ${1:-} == "--help" || ${1:-} == "-h" ]]; then
  usage
  exit 0
fi
if (( $# == 0 || $# > 2 )) || { (( $# == 2 )) && [[ $1 != measure ]]; }; then
  usage >&2
  exit 2
fi

if (( $# == 2 )); then
  baseline_json="$2"
  if [[ "$baseline_json" != /* ]]; then
    baseline_json="$PWD/$baseline_json"
  fi
  if [[ ! -f "$baseline_json" || ! -r "$baseline_json" ]]; then
    printf 'Baseline JSON is not a readable file: %s\n' "$2" >&2
    exit 2
  fi
fi

if [[ -n ${IBD_OUTPUT_DIR:-} ]]; then
  output_dir="$IBD_OUTPUT_DIR"
  if [[ "$output_dir" != /* ]]; then
    output_dir="$PWD/$output_dir"
  fi
else
  output_dir=target/benchmarks/ibd
fi
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
python_bin=${PYTHON:-python3}
bench_args=(--locked -p bitcoin-rs-node --no-default-features --features ibd-bench)
campaign=( "$python_bin" tools/benchmark-campaign/ibd_bench.py )

case "$1" in
  check)
    "$python_bin" -m unittest discover -s tools/benchmark-campaign -p 'test_*.py' -v
    ./forge test "${bench_args[@]}" --bench evidence
    ./forge clippy "${bench_args[@]}" --bench evidence --bench sync_pipeline -- -D warnings
    ./forge clippy --locked -p bitcoin-rs --no-default-features --features ibd-bench \
      --bin bitcoin-rs -- -D warnings
    ;;
  smoke)
    ./forge test "${bench_args[@]}" --bench sync_pipeline -- --smoke \
      --output "$output_dir/smoke.json"
    ./forge test "${bench_args[@]}" --bench sync_pipeline -- --mode window-attribution \
      --arm control --output "$output_dir/smoke-window.json"
    ;;
  measure)
    if (( $# == 2 )); then
      BASELINE_JSON="$baseline_json" "$python_bin" - <<'PY'
import json
import os
import sys
from pathlib import Path

try:
    document = json.loads(Path(os.environ["BASELINE_JSON"]).read_text(encoding="utf-8"))
except (OSError, ValueError) as error:
    print(f"Baseline JSON is malformed: {error}", file=sys.stderr)
    raise SystemExit(2) from error
if not isinstance(document, dict):
    print("Baseline JSON is malformed: the root must be an object", file=sys.stderr)
    raise SystemExit(2)
if document.get("schema") not in {"ibd-campaign-result-v1", "ibd-harness-result-v1"}:
    print("Baseline JSON is malformed: unsupported benchmark result schema", file=sys.stderr)
    raise SystemExit(2)
inner = document.get("harness_result") if document.get("schema") == "ibd-campaign-result-v1" and "harness_result" in document else document
if not isinstance(inner, dict):
    print("Baseline JSON is malformed: harness_result must be an object", file=sys.stderr)
    raise SystemExit(2)
workloads = inner.get("workloads")
if (
    not isinstance(workloads, list)
    or not workloads
    or any(not isinstance(workload, dict) for workload in workloads)
):
    print("Baseline JSON is malformed: workloads must be a non-empty array of objects", file=sys.stderr)
    raise SystemExit(2)
PY
    fi
    "${campaign[@]}" run --features "" --mode all --corpus-profile spend-heavy \
      --seed-blocks 100 --blocks 64 --warmup 1 --runs 5 --dbcache 256 \
      --output "$output_dir/measure.json"
    if (( $# == 2 )); then
      "${campaign[@]}" compare --baseline "$baseline_json" --candidate "$output_dir/measure.json" \
        --json-out "$output_dir/compare.json" --markdown-out "$output_dir/compare.md"
    fi
    ;;
  *)
    usage >&2
    exit 2
    ;;
esac
