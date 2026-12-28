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

output_dir=${IBD_OUTPUT_DIR:-}
if [[ -n "$output_dir" && "$output_dir" != /* ]]; then
  output_dir="$PWD/$output_dir"
fi
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
output_dir=${output_dir:-"$PWD/target/benchmarks/ibd"}
python_bin=${PYTHON:-python3}
bench_args=(--locked -p bitcoin-rs-node --no-default-features --features ibd-bench)
campaign=( "$python_bin" tools/benchmark-campaign/ibd_bench.py )

require_new_results() {
  local path
  for path in "$@"; do
    if [[ -e "$path" || -L "$path" ]]; then
      printf 'Incomplete IBD results: %s already exists; use a fresh IBD_OUTPUT_DIR\n' "$path" >&2
      exit 1
    fi
  done
}

validate_results() {
  "$python_bin" - "$@" <<'PY'
import json
import sys
from pathlib import Path


def read_report(path: Path) -> dict[str, object]:
    document = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(document, dict):
        raise ValueError("the root must be an object")
    return document


def require_rows(report: dict[str, object], key: str) -> None:
    rows = report.get(key)
    if not isinstance(rows, list) or not rows or not all(isinstance(row, dict) for row in rows):
        raise ValueError(f"{key} must be a non-empty array of objects")


def validate_baseline(path: Path) -> None:
    document = read_report(path)
    schema = document.get("schema")
    if schema not in ("ibd-campaign-result-v1", "ibd-harness-result-v1"):
        raise ValueError("unsupported benchmark result schema")
    if schema == "ibd-campaign-result-v1" and "harness_result" in document:
        harness = document["harness_result"]
        if not isinstance(harness, dict):
            raise ValueError("harness_result must be an object")
        document = harness
    require_rows(document, "workloads")


def validate_result(path: Path) -> None:
    if path.is_symlink() or not path.is_file():
        raise ValueError("missing regular file")
    if path.name == "compare.md":
        if not path.read_text(encoding="utf-8").strip():
            raise ValueError("empty comparison")
        return

    report = read_report(path)
    if path.name == "compare.json":
        if report.get("schema") != "ibd-compare-result-v1":
            raise ValueError("expected a comparison result")
        if report.get("diagnostic_unmatched") is not False or report.get("mismatches") != []:
            raise ValueError("expected a matched comparison")
        require_rows(report, "comparisons")
        return
    if path.name == "measure.json":
        harness = report.get("harness_result")
        if report.get("schema") != "ibd-campaign-result-v1" or not isinstance(harness, dict):
            raise ValueError("expected a campaign result")
        report = harness
    if report.get("schema") != "ibd-harness-result-v1":
        raise ValueError("expected a harness result")
    require_rows(report, "workloads")


baseline = sys.argv[1] == "baseline"
validate = validate_baseline if baseline else validate_result
for name in sys.argv[2:]:
    try:
        validate(Path(name))
    except (OSError, ValueError, RecursionError) as error:
        label = "Baseline JSON is malformed" if baseline else f"Incomplete IBD results: {name}"
        print(f"{label}: {error}", file=sys.stderr)
        raise SystemExit(2 if baseline else 1) from error
PY
}

case "$1" in
  check)
    "$python_bin" -m unittest discover -s tools/benchmark-campaign -p 'test_*.py' -v
    cargo test "${bench_args[@]}" --bench evidence
    cargo clippy "${bench_args[@]}" --bench evidence --bench sync_pipeline -- -D warnings
    cargo clippy --locked -p bitcoin-rs --no-default-features --features ibd-bench \
      --bin bitcoin-rs -- -D warnings
    exit 0
    ;;
  smoke)
    results=("$output_dir/smoke.json" "$output_dir/smoke-window.json")
    require_new_results "${results[@]}"
    cargo test "${bench_args[@]}" --bench sync_pipeline -- --smoke \
      --output "$output_dir/smoke.json"
    cargo test "${bench_args[@]}" --bench sync_pipeline -- --mode window-attribution \
      --arm control --output "$output_dir/smoke-window.json"
    ;;
  measure)
    results=("$output_dir/measure.json")
    if (( $# == 2 )); then
      validate_results baseline "$baseline_json"
      results+=("$output_dir/compare.json" "$output_dir/compare.md")
    fi
    require_new_results "${results[@]}"
    "${campaign[@]}" run --features "" --mode all --corpus-profile spend-heavy \
      --seed-blocks 100 --blocks 64 --warmup 1 --runs 5 --dbcache 256 \
      --output "$output_dir/measure.json"
    if (( $# == 2 )); then
      validate_results measure "$output_dir/measure.json"
      "${campaign[@]}" compare --baseline "$baseline_json" --candidate "$output_dir/measure.json" \
        --json-out "$output_dir/compare.json" --markdown-out "$output_dir/compare.md"
    fi
    ;;
  *)
    usage >&2
    exit 2
    ;;
esac

validate_results "$1" "${results[@]}"
