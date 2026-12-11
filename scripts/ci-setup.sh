#!/usr/bin/env bash
set -euo pipefail

# Single pinned nightly for every toolchain-flag caller. Dated toolchains stay
# available upstream; the bare `nightly` alias floats and breaks reruns.
BITCOIN_RS_NIGHTLY_PIN="nightly-2026-11-13"

# Bounded retries for transient network and host failures. Each attempt is
# one simple command so a final failure still trips `set -e`.
# CI_RETRY_DELAY overrides the pause between attempts (tests set it to 0).
retry() {
  local attempts=3 delay="${CI_RETRY_DELAY:-2}" n=1
  while :; do
    if "$@"; then
      return 0
    fi
    if [ "$n" -ge "$attempts" ]; then
      return 1
    fi
    n=$((n + 1))
    sleep "$delay"
  done
}

# Flags for every CI download: retry transient failures with backoff, bound
# the whole transfer, and abort stalled connections. Same retry shape as
# scripts/install-bitcoind.sh plus timeouts.
CURL_FLAGS=(--retry 5 --retry-delay 4 --retry-max-time 600 --connect-timeout 10 --max-time 600 --speed-limit 1024 --speed-time 30)

if [ "$1" = changed ]; then
  [ "${GITHUB_EVENT_NAME:-}" = pull_request ] || exit 0
  retry git fetch -q --depth=1 origin "$GITHUB_BASE_REF" || exit 2
  git diff --name-only FETCH_HEAD HEAD > /tmp/changed.txt || exit 2
  grep -Eq "$2" /tmp/changed.txt
  exit
fi

# Print the pinned nightly for callers that must resolve the toolchain in
# the same step (GITHUB_ENV only takes effect in later steps).
if [ "$1" = nightly-pin ]; then
  printf '%s\n' "${BITCOIN_RS_NIGHTLY:-$BITCOIN_RS_NIGHTLY_PIN}"
  exit 0
fi

gh=https://github.com
tool() {
  local d; d="$(mktemp -d)"
  curl -fsSL "${CURL_FLAGS[@]}" -o "$d/t.tgz" "$2"
  echo "$3  $d/t.tgz" | sha256sum --check --strict -
  tar -xzf "$d/t.tgz" -C "$d"
  sudo install -m 0755 "$(find "$d" -type f -name "$1" | head -n 1)" "/usr/local/bin/$1"
}
binary() {
  local d; d="$(mktemp -d)"
  curl -fsSL "${CURL_FLAGS[@]}" -o "$d/$1" "$2"
  echo "$3  $d/$1" | sha256sum --check --strict -
  sudo install -m 0755 "$d/$1" "/usr/local/bin/$1"
}

for t in "$@"; do
  case "$t" in
    apt) if ! dpkg -s cmake libboost-dev libclang-dev mold ripgrep >/dev/null 2>&1; then
      retry sudo apt-get update -qq
      retry sudo apt-get install -y -qq cmake libboost-dev libclang-dev mold ripgrep
    fi ;;
    nextest) tool cargo-nextest "$gh/nextest-rs/nextest/releases/download/cargo-nextest-0.9.151/cargo-nextest-0.9.151-x86_64-unknown-linux-gnu.tar.gz" 1d4ce302b820c41f4b89c5fb9bce45f0f0c94882c1cf08fc360caf08be6e7df4 ;;
    deny) tool cargo-deny "$gh/EmbarkStudios/cargo-deny/releases/download/0.20.2/cargo-deny-0.20.2-x86_64-unknown-linux-musl.tar.gz" 9f12ed4c49936e09b48bf862b595cde2fe64fcbd9d74dfacac6131ca824c8d5f ;;
    mdbook) tool mdbook "$gh/rust-lang/mdBook/releases/download/v0.5.4/mdbook-v0.5.4-x86_64-unknown-linux-gnu.tar.gz" 3f28de05dafca9d0f2eab99c662116b0e37b89b1d96a08f8f430b9eeae958cd7 ;;
    fuzz) tool cargo-fuzz "$gh/rust-fuzz/cargo-fuzz/releases/download/0.13.2/cargo-fuzz-0.13.2-x86_64-unknown-linux-musl.tar.gz" b5b704018b63e0f151c17a057ac53b5111e1db545d1b9f72fee79f08a545931c ;;
    helm) tool helm "https://get.helm.sh/helm-v4.3.2-linux-amd64.tar.gz" d1c0278d46beab79582d7e50f5b3dc206944ba8e577cde618513fd07daa53983 ;;
    kind) binary kind "$gh/kubernetes-sigs/kind/releases/download/v0.33.0/kind-linux-amd64" aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d ;;
    kubeconform) tool kubeconform "$gh/yannh/kubeconform/releases/download/v0.8.0/kubeconform-linux-amd64.tar.gz" 9bc2bffbf71f261128533edaf912153948b7ff238f9a531ae6d34466ec287883 ;;
    corpus) retry git clone -q --depth 1 "$gh/gosuda/bitcoin-rs-fuzz-corpus.git" /tmp/fuzz-corpus ;;
    nightly)
      pin="${BITCOIN_RS_NIGHTLY:-$BITCOIN_RS_NIGHTLY_PIN}"
      retry timeout 600 rustup toolchain install "$pin" --profile minimal --component llvm-tools-preview
      if [ -n "${GITHUB_ENV:-}" ]; then
        printf 'BITCOIN_RS_NIGHTLY=%s\n' "$pin" >> "$GITHUB_ENV"
      fi
      ;;
    msrv) retry rustup toolchain install 1.99.0 --profile minimal --component clippy ;;
    *) echo "unknown tool: $t" >&2; exit 2 ;;
  esac
done
