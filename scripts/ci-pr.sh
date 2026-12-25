#!/usr/bin/env bash
# Gate commands shared by CI, pre-commit, and CONTRIBUTING.md.
# PR lanes fail fast; deep collects every failure. Build/test lanes are
# kernel-free; deny resolves the kernel graph without compiling it.
set -euo pipefail

cd "$(dirname "$0")/.."

usage() {
  echo "usage: $0 {fmt|clippy [lane]|test-crates [lane]|test-binary [--shared-g17-scratch=PATH]|test-workspace [--shared-g17-scratch=PATH]|test|deny|contracts|book|deep|all|proofs}" >&2
  exit 2
}

[[ $# -ge 1 && $# -le 2 ]] || usage
[[ $# -eq 1 || "$1" == "test-crates" || "$1" == "clippy" || "$1" == "test-binary" || "$1" == "test-workspace" ]] || usage

failures=0
collect_failures=false

profile() {
  local label="$1"
  shift
  echo "==> ${label}"
  if "$@"; then
    echo "==> ok: ${label}"
  else
    echo "==> FAILED: ${label}" >&2
    failures=$((failures + 1))
    [[ "$collect_failures" == true ]] || exit 1
  fi
}

finish() {
  if [[ ${failures} -gt 0 ]]; then
    echo "${failures} profile(s) failed" >&2
    exit 1
  fi
}

cargo_test() {
  if command -v cargo-nextest >/dev/null 2>&1; then
    cargo nextest run --locked --no-fail-fast "$@"
  else
    cargo test --locked --no-fail-fast "$@"
  fi
}

clippy_lane_services() {
  profile "clippy: services and tools (kernel-free)" \
    cargo clippy --locked --workspace --all-targets \
      --features bitcoin-rs-wire/silent-payments,bitcoin-rs-wire/zmq \
      --exclude bitcoin-rs --exclude bitcoin-rs-node \
      --exclude bitcoin-rs-consensus --exclude bitcoin-rs-chain \
      --exclude bitcoin-rs-e2e --exclude bitcoin-rs-p2p \
      -- -D warnings
  profile "clippy: bitcoin-rs-chain (native)" \
    cargo clippy --locked -p bitcoin-rs-chain \
      --all-targets -- -D warnings
  profile "clippy: bitcoin-rs-node (zmq,silent-payments,p2mr-pqsig; opt-in benches: ci-ibd check)" \
    cargo clippy --locked -p bitcoin-rs-node \
      --no-default-features --features zmq,silent-payments,p2mr-pqsig --all-targets -- -D warnings
  # All-target builds unify test-seam features through dev-dependencies. Check
  # the operator build separately so test-only capabilities cannot hide here.
  profile "check: bitcoin-rs (production silent-payments)" \
    cargo check --locked -p bitcoin-rs \
      --no-default-features --features silent-payments
}

clippy_lane_node_runtime() {
  profile "clippy: node runtime and p2p" \
    cargo clippy --locked -p bitcoin-rs -p bitcoin-rs-e2e -p bitcoin-rs-p2p \
      --features bitcoin-rs/silent-payments,bitcoin-rs/p2mr-pqsig,bitcoin-rs-p2p/test-seam \
      --all-targets -- -D warnings
  profile "clippy: bitcoin-rs process suite (default features)" \
    cargo clippy --locked -p bitcoin-rs --test suite -- -D warnings
  profile "clippy: bitcoin-rs-consensus (native)" \
    cargo clippy --locked -p bitcoin-rs-consensus \
      --no-default-features --all-targets -- -D warnings
  profile "clippy: bitcoin-rs-consensus (p2mr-pqsig)" \
    cargo clippy --locked -p bitcoin-rs-consensus \
      --no-default-features --features p2mr-pqsig --all-targets -- -D warnings
}

clippy_profiles() {
  local lane="${1:-all}"
  case "$lane" in
    all)
      clippy_lane_services
      clippy_lane_node_runtime
      ;;
    services)
      clippy_lane_services
      ;;
    node-runtime)
      clippy_lane_node_runtime
      ;;
    *)
      echo "unknown clippy lane: $lane" >&2
      exit 2
      ;;
  esac
}

test_crates_silent_payments() {
  profile "test: bitcoin-rs (silent-payments process)" \
    cargo_test -p bitcoin-rs --no-default-features --features silent-payments --test suite silent_payments::
  profile "test: bitcoin-rs (certified inputs process)" \
    cargo_test -p bitcoin-rs --no-default-features --features silent-payments --test suite block_inputs::
  profile "test: bitcoin-rs (p2mr-pqsig configuration)" \
    cargo_test -p bitcoin-rs --no-default-features --features zmq,p2mr-pqsig \
      --bin bitcoin-rs bip360
}

test_crates_storage_engine() {
  profile "test: bitcoin-rs-storage-convert" \
    cargo_test -p bitcoin-rs-storage-convert
  profile "test: bitcoin-rs-storage-convert (surrealkv, mdbx)" \
    cargo_test -p bitcoin-rs-storage-convert --features surrealkv,mdbx --test suite engine_copy::
  profile "test: bitcoin-rs-storage (surrealkv, mdbx)" \
    cargo_test -p bitcoin-rs-storage --features surrealkv,mdbx --test suite
  profile "test: bitcoin-rs-storage mdbx_bounded_read_allocation (mdbx)" \
    cargo_test -p bitcoin-rs-storage --features surrealkv,mdbx --test mdbx_bounded_read_allocation
  profile "test: bitcoin-rs-storage utxo_query_lifetime" \
    cargo_test -p bitcoin-rs-storage --test utxo_query_lifetime
}

test_crates_index() {
  profile "test: bitcoin-rs-index (namespace recovery)" \
    cargo_test -p bitcoin-rs-index --features surrealkv,mdbx --lib runtime::startup::tests::namespace_reset::
  profile "test: bitcoin-rs-index (populated namespace recreation)" \
    cargo_test -p bitcoin-rs-index --features surrealkv,mdbx --lib incompatible_populated_index_reopens_without_writing_obsolete_rows
  profile "test: bitcoin-rs-index (worker failure isolation)" \
    cargo_test -p bitcoin-rs-index --features surrealkv,mdbx --lib unusable_worker_makes_queries_unavailable
  profile "test: bitcoin-rs-index (integration suite)" \
    cargo_test -p bitcoin-rs-index --test suite
  profile "test: bitcoin-rs-index (parse-once)" \
    cargo_test -p bitcoin-rs-index --test parse_once
  profile "test: bitcoin-rs-index (bulk script allocation)" \
    cargo test --locked -p bitcoin-rs-index --test bulk_script_allocation
  profile "test: bitcoin-rs-index (silent-payments codec)" \
    cargo_test -p bitcoin-rs-index --features silent-payments --test suite silent_payments::
}

test_crates_consensus_chain() {
  # Per-crate profiles may use checked-in fixtures but need no pinned Core
  # daemon. Tests launching that daemon run in the workspace lane below.
  # Smallest first.
  # consensus owns the QAC-05 corpus-decoder gate (BITCOIN_RS_FUZZ_CORPUS);
  # it must run in the PR lane, not only the merge-only workspace lane.
  profile "test: bitcoin-rs-consensus" \
    cargo_test -p bitcoin-rs-consensus
  profile "test: bitcoin-rs-consensus (p2mr-pqsig)" \
    cargo_test -p bitcoin-rs-consensus --features p2mr-pqsig -- p2mr script::pq
  profile "test: bitcoin-rs-consensus (p2mr-pqsig, scalar Falcon)" \
    cargo_test -p bitcoin-rs-consensus --no-default-features \
      --features p2mr-pqsig,fn-dsa-vrfy/no_avx2 -- \
      a_falcon_signed_leaf_spend_passes_and_a_changed_signature_or_key_version_fails \
      one_changed_key_message_or_signature_bit_fails_each_valid_signature
  profile "test: P2MR benchmark acceptance and rejection" \
    env PQ_BENCH_PROCESS_RSS=1 RAYON_NUM_THREADS=4 \
    cargo bench --locked -p bitcoin-rs-consensus --features p2mr-pqsig \
      --bench pq_block_validation --profile test -- rounds=1 max-inputs=2 max-checks=4
  # The offline CLI uses the checked-in Core snapshot, not a running daemon.
  profile "test: bitcoin-rs-snapshot" \
    cargo_test -p bitcoin-rs-snapshot
  profile "test: bitcoin-rs-chain (native)" \
    cargo_test -p bitcoin-rs-chain
  profile "test: bitcoin-rs-p2p" \
    cargo_test -p bitcoin-rs-p2p
}

test_crates_node() {
  profile "test: bitcoin-rs-node (zmq)" \
    cargo_test -p bitcoin-rs-node \
      --no-default-features --features zmq
  profile "test: bitcoin-rs-node (bip360, p2mr-pqsig)" \
    cargo_test -p bitcoin-rs-node \
      --no-default-features --features zmq,p2mr-pqsig --lib bip360
  profile "test: bitcoin-rs-node (pool-sv2)" \
    cargo_test -p bitcoin-rs-node \
      --no-default-features --features pool-sv2
}

test_crates_wire() {
  profile "test: bitcoin-rs-wire (no default features)" \
    cargo_test -p bitcoin-rs-wire --no-default-features
  profile "test: bitcoin-rs-wire (pool, pool-sv2)" \
    cargo_test -p bitcoin-rs-wire --features pool,pool-sv2
  profile "test: bitcoin-rs-divergence-monitor (unit)" \
    cargo_test -p bitcoin-rs-divergence-monitor --bin divergence-monitor
  profile "test: bitcoin-rs-wire (silent-payments adapter)" \
    cargo_test -p bitcoin-rs-wire --features silent-payments --lib handlers::silent_payments
}

test_crates_profiles() {
  local lane="${1:-all}"
  case "$lane" in
    all)
      test_crates_silent_payments
      test_crates_storage_engine
      test_crates_index
      test_crates_consensus_chain
      test_crates_node
      test_crates_wire
      ;;
    silent-payments) test_crates_silent_payments ;;
    storage) test_crates_storage_engine; test_crates_index ;;
    storage-engine) test_crates_storage_engine ;;
    index) test_crates_index ;;
    consensus-chain) test_crates_consensus_chain ;;
    node-wire) test_crates_node; test_crates_wire ;;
    node) test_crates_node ;;
    wire) test_crates_wire ;;
    *)
      echo "unknown test-crates lane: $lane" >&2
      exit 2
      ;;
  esac
}

test_with_consumers() (
  local shared_scratch="$1"
  local scratch
  shift
  if [[ "${TMPDIR:-/tmp}" != /* ]]; then
    export TMPDIR="$PWD/$TMPDIR"
  fi
  if [[ -n "$shared_scratch" ]]; then
    scratch="$shared_scratch"
    if [[ "$scratch" != /* ]]; then
      scratch="$PWD/$scratch"
    fi
  else
    scratch=$(mktemp -d "${TMPDIR:-/tmp}/bitcoin-rs-g17.XXXXXXXX") || return 1
    trap 'rm -rf -- "$scratch"' EXIT
  fi
  BITCOIN_RS_G17_TARGET="$scratch/target" cargo_test "$@"
)

test_binary_and_workspace_profiles() {
  local scratch
  local cleanup_scratch
  if [[ "${TMPDIR:-/tmp}" != /* ]]; then
    export TMPDIR="$PWD/$TMPDIR"
  fi
  scratch=$(mktemp -d "${TMPDIR:-/tmp}/bitcoin-rs-g17.XXXXXXXX") || return 1
  printf -v cleanup_scratch 'rm -rf -- %q' "$scratch"
  trap "$cleanup_scratch" EXIT
  test_binary_profiles "$scratch"
  test_workspace_profiles "$scratch"
  rm -rf -- "$scratch"
  trap - EXIT
}

test_binary_profiles() {
  local g17_shared_scratch="${1:-}"
  # Requires the pinned Core fixture. Formal checks have their own workflow.
  profile "test: bitcoin-rs binary" \
    test_with_consumers "$g17_shared_scratch" -p bitcoin-rs
  profile "test: bitcoin-rs (bip360-p2mr-pqsig Core differential, p2mr-pqsig)" \
    cargo_test -p bitcoin-rs --features p2mr-pqsig --test suite bip360_p2mr::
}

test_workspace_profiles() {
  local g17_shared_scratch="${1:-}"
  # Also expects the pinned fixtures: bin/bitcoin-rs is a workspace member,
  # so this profile runs its default-feature (zmq) test binaries,
  # including the process-harness suite that launches the pinned bitcoind.
  profile "test: workspace (kernel-free)" \
    test_with_consumers "$g17_shared_scratch" --workspace \
      --exclude bitcoin-rs-consensus --exclude bitcoin-rs-chain \
      --exclude bitcoin-rs-p2p \
      --exclude bitcoin-rs-node --exclude bitcoin-rs-wire \
      --exclude bitcoin-rs-snapshot
  # The serving package owns libzmq. Its feature-gated process subscriber must
  # run explicitly so feature resolution cannot turn it into a zero-test
  # binary. Build and identify the daemon with the same default zmq profile.
  profile "test: bitcoin-rs-wire (zmq, process notifications)" test_rpc_reorg_notifications
}

test_rpc_reorg_notifications() {
  cargo build --locked -p bitcoin-rs || return $?
  local target_dir="${CARGO_TARGET_DIR:-$PWD/target}"
  if [[ "$target_dir" != /* ]]; then
    target_dir="$PWD/$target_dir"
  fi
  BITCOIN_RS_NODE="$target_dir/debug/bitcoin-rs" \
    cargo_test -p bitcoin-rs-wire --features zmq
}

# Proof lanes. `all` does not call this stage: CI runners carry no Kani,
# Lean, or Aeneas toolchain. AGENTS.md requires it for proof-owning changes.
proofs_stage() {
  local log_dir
  log_dir="$PWD/target/proofs-logs"
  mkdir -p "$log_dir"

  local -a kani_crates=()
  if [[ -n "${PROOFS_CRATES:-}" ]]; then
    read -r -a kani_crates <<< "${PROOFS_CRATES}"
  else
    while IFS= read -r crate; do
      [[ -n "$crate" ]] && kani_crates+=("$crate")
    done < <(find crates bin tools -path '*/src/*' -name proofs.rs -type f \
      | sed 's|/src/.*||' | sort -u)
  fi

  local nproc_val
  nproc_val=$(nproc 2>/dev/null || echo 1)
  local num_crates
  num_crates="${#kani_crates[@]}"
  local default_jobs
  default_jobs=$(( num_crates < nproc_val ? num_crates : nproc_val ))
  if (( default_jobs < 1 )); then
    default_jobs=1
  fi
  local proof_jobs
  proof_jobs="${PROOFS_JOBS-$default_jobs}"
  if ! [[ "$proof_jobs" =~ ^[0-9]+$ ]]; then
    echo "PROOFS_JOBS must be a decimal integer in 1..9223372036854775807" >&2
    return 2
  fi
  proof_jobs="${proof_jobs#"${proof_jobs%%[!0]*}"}"
  proof_jobs="${proof_jobs:-0}"
  if [[ "$proof_jobs" == 0 || ${#proof_jobs} -gt 19 ||
        ( ${#proof_jobs} -eq 19 && "$proof_jobs" > 9223372036854775807 ) ]]; then
    echo "PROOFS_JOBS must be a decimal integer in 1..9223372036854775807" >&2
    return 2
  fi

  local -a kani_cmd=(cargo kani --tests -Z stubbing)
  if [[ -n "${PROOFS_KANI_CMD:-}" ]]; then
    read -r -a kani_cmd <<< "$PROOFS_KANI_CMD"
  fi
  if (( num_crates > 0 )); then
    local -a version_cmd=()
    local version_token
    local kani_seen=0
    for version_token in "${kani_cmd[@]}"; do
      case "$version_token" in
        kani|*/kani|cargo-kani|*/cargo-kani) kani_seen=1 ;;
        --cbmc-args|--cbmc-args=*) break ;;
        --) if (( kani_seen )); then break; fi ;;
      esac
      version_cmd+=("$version_token")
    done
    local actual
    actual=$("${version_cmd[@]}" --version) || return 1
    local first_line
    first_line="${actual%%$'\n'*}"
    if [[ "$first_line" != 'Kani Rust Verifier 0.68.0 '* || "$first_line" != *'(cargo plugin)' ]]; then
      printf 'Expected Kani 0.68.0, got: %s\n' "$first_line" >&2
      return 1
    fi
  fi

  local -a pending_pids=()
  local -A job_labels=()
  local -A job_logs=()
  local -A job_starts=()
  local stage_failed=0

  report_job() {
    local pid="$1"
    local rc=0
    wait "$pid" || rc=$?
    local label
    label="${job_labels[$pid]}"
    local log
    log="${job_logs[$pid]}"
    local start
    start="${job_starts[$pid]}"
    local duration
    duration=$((SECONDS - start))

    if (( rc == 0 )); then
      echo "==> ok: ${label} (${duration}s)"
      if [[ "${PROOFS_VERBOSE:-0}" == "1" ]]; then
        cat "${log}"
      fi
    else
      echo "==> FAILED: ${label} (${duration}s)" >&2
      echo "--- Log: ${log} ---" >&2
      cat "${log}" >&2
      echo "--- End log: ${log} ---" >&2
      stage_failed=$((stage_failed + 1))
    fi
  }

  reap() {
    local -n pool="$1"
    local allow_fallback="$2"
    local fin=""
    local process
    wait -n -p fin "${pool[@]}" || true
    if [[ -z "$fin" ]]; then
      for process in "${pool[@]}"; do
        if ! kill -0 "$process" 2>/dev/null; then
          fin="$process"
          break
        fi
      done
      if [[ -z "$fin" && "$allow_fallback" == "1" && ${#pool[@]} -gt 0 ]]; then
        fin="${pool[0]}"
      fi
    fi
    report_job "$fin"
    local -a survivors=()
    for process in "${pool[@]}"; do
      [[ "$process" == "$fin" ]] || survivors+=("$process")
    done
    pool=("${survivors[@]}")
    survivors=()
    for process in "${pending_pids[@]}"; do
      [[ "$process" == "$fin" ]] || survivors+=("$process")
    done
    pending_pids=("${survivors[@]}")
  }

  local lean_log
  lean_log="$log_dir/lean.log"
  local lean_start
  lean_start=$SECONDS
  echo "==> lean: pipeline"
  (
    set -euo pipefail
    if [[ ! -x scripts/extract_lean.sh ]]; then
      echo "scripts/extract_lean.sh is missing" >&2
      exit 1
    fi
    local -a extract_cmd=(./scripts/extract_lean.sh --check)
    if [[ -n "${PROOFS_EXTRACT_LEAN_CMD:-}" ]]; then
      read -r -a extract_cmd <<< "${PROOFS_EXTRACT_LEAN_CMD}"
    fi
    "${extract_cmd[@]}"
    env -C docs/lean lake build
    local scan_rc=0
    rg -n '\bsorry\b|\badmit\b|\baxiom\b|\bnative_decide\b' docs/lean \
      --glob '!**/Extracted/**' || scan_rc=$?
    case "$scan_rc" in
      0) echo "unfinished Lean proof found in docs/lean" >&2; exit 1 ;;
      1) ;;
      *) echo "Lean proof scan failed with exit code ${scan_rc}" >&2; exit 1 ;;
    esac
  ) > "$lean_log" 2>&1 &
  local lean_pid
  lean_pid=$!
  pending_pids+=("$lean_pid")
  job_labels[$lean_pid]="lean: pipeline"
  job_logs[$lean_pid]="$lean_log"
  job_starts[$lean_pid]=$lean_start

  if [[ -f scripts/check_models.py ]]; then
    if [[ "${PROOFS_MODELS:-1}" == "0" ]]; then
      echo "==> models: skipped (PROOFS_MODELS=0)"
    else
      local models_log
      models_log="$log_dir/models.log"
      local models_start
      models_start=$SECONDS
      echo "==> models: check_models"
      python3 scripts/check_models.py --jobs "$proof_jobs" > "$models_log" 2>&1 &
      local models_pid
      models_pid=$!
      pending_pids+=("$models_pid")
      job_labels[$models_pid]="models: check_models"
      job_logs[$models_pid]="$models_log"
      job_starts[$models_pid]=$models_start
    fi
  fi

  local -a running_kani=()
  local -A kani_features=([crates/storage]=mdbx)
  local crate
  for crate in "${kani_crates[@]}"; do
    crate="$(python3 -c 'import os, sys; root = os.path.realpath(os.getcwd()); print(os.path.relpath(os.path.realpath(sys.argv[1]), root))' "$crate")"
    local crate_name
    crate_name="${crate##*/}"
    local kani_target_dir
    kani_target_dir="$PWD/target/kani/${crate_name}"
    mkdir -p "$kani_target_dir"
    local kani_log
    kani_log="$log_dir/kani-${crate_name}.log"
    local kani_label
    kani_label="kani: ${crate}"
    local kani_start
    kani_start=$SECONDS

    echo "==> ${kani_label}"
    (
      set -euo pipefail
      source scripts/proof-rustflags.sh
      local -a cmd=("${kani_cmd[@]}")
      if [[ -z "${PROOFS_KANI_CMD:-}" && -n "${kani_features[$crate]:-}" ]]; then
        cmd+=(--features "${kani_features[$crate]}")
      fi
      env -C "${crate}" CARGO_TARGET_DIR="${kani_target_dir}" "${cmd[@]}"
    ) > "$kani_log" 2>&1 &
    local kani_pid
    kani_pid=$!

    pending_pids+=("$kani_pid")
    running_kani+=("$kani_pid")
    job_labels[$kani_pid]="$kani_label"
    job_logs[$kani_pid]="$kani_log"
    job_starts[$kani_pid]=$kani_start

    if (( ${#running_kani[@]} >= proof_jobs )); then
      reap running_kani 0
    fi
  done

  while (( ${#pending_pids[@]} > 0 )); do
    reap pending_pids 1
  done

  if (( stage_failed > 0 )); then
    failures=$((failures + stage_failed))
    return 1
  fi
}

case "$1" in
  fmt)
    cargo fmt --all -- --check
    ;;

  clippy)
    clippy_profiles "${2:-all}"
    ;;

  test-crates)
    test_crates_profiles "${2:-all}"
    ;;

  test-binary)
    if [[ $# -eq 2 ]]; then
      [[ "$2" == --shared-g17-scratch=* ]] || usage
      test_binary_profiles "${2#--shared-g17-scratch=}"
    else
      test_binary_profiles
    fi
    ;;

  test-workspace)
    if [[ $# -eq 2 ]]; then
      [[ "$2" == --shared-g17-scratch=* ]] || usage
      test_workspace_profiles "${2#--shared-g17-scratch=}"
    else
      test_workspace_profiles
    fi
    ;;

  test)
    # Local composition of every test lane, smallest first. CI runs the
    # lanes as parallel jobs (.github/workflows/ci.yml); this subcommand
    # stays the full sequential gate for pre-commit and local use.
    "$0" test-crates
    (
      if [[ "${TMPDIR:-/tmp}" != /* ]]; then
        export TMPDIR="$PWD/$TMPDIR"
      fi
      scratch=$(mktemp -d "${TMPDIR:-/tmp}/bitcoin-rs-g17.XXXXXXXX") || exit 1
      trap 'rm -rf -- "$scratch"' EXIT
      "$0" test-binary "--shared-g17-scratch=$scratch"
      "$0" test-workspace "--shared-g17-scratch=$scratch"
    )
    ;;

  deny)
    # Full dependency graph: every storage backend plus the kernel engine.
    # cargo-deny 0.22 takes the cargo metadata flags before the subcommand.
    cargo deny \
      --workspace --features "kernel" \
      check
    # template-provider and compact-filter-interop keep their own lockfiles outside the root graph, so a
    # yanked or advisory-hit crate there would go unchecked. Each of those two
    # carries a scoped config: advisories is enforced, and its
    # bans/sources sections document the forced-external splits only.
    cargo deny \
      --locked \
      --manifest-path tools/stratum-sv2/template-provider/Cargo.toml \
      --config tools/stratum-sv2/template-provider/deny.toml \
      check advisories
    cargo deny \
      --locked \
      --manifest-path tools/compact-filter-interop/Cargo.toml \
      --config tools/compact-filter-interop/deny.toml \
      check advisories
    ;;

  contracts)
    cargo run --locked -p contract-index -- --check
    ;;

  book)
    if ! command -v mdbook >/dev/null 2>&1; then
      echo "mdbook is missing; install it with: cargo install mdbook --locked --version 0.5.4" >&2
      exit 1
    fi
    profile "book: mdbook build" mdbook build docs/book
    profile "book: link check" python3 scripts/check_book_links.py docs/book
    ;;

  proofs)
    proofs_stage
    ;;

  deep)
    collect_failures=true
    clippy_profiles
    test_crates_profiles all
    test_binary_and_workspace_profiles
    finish
    ;;

  all)
    "$0" fmt || failures=$((failures + 1))
    "$0" deep || failures=$((failures + 1))
    "$0" deny || failures=$((failures + 1))
    "$0" contracts || failures=$((failures + 1))
    finish
    ;;

  *)
    usage
    ;;
esac
