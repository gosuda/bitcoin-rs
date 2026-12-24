#!/usr/bin/env bash
set -euo pipefail

BITCOIN_RS_NIGHTLY_PIN="nightly-2026-11-13"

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

CURL_FLAGS=(--retry 5 --retry-delay 4 --retry-max-time 600 --connect-timeout 10 --max-time 600 --speed-limit 1024 --speed-time 30)

[[ $# -gt 0 ]] || exit 2
if [ "$1" = changed ]; then
  [[ $# == 2 && -n $2 ]] || exit 2
  [ "${GITHUB_EVENT_NAME:-}" = pull_request ] || exit 0
  [[ ${CI_BASE_SHA:-} =~ ^[[:xdigit:]]{40}$ ]] || exit 2
  changed_file="$(mktemp "${TMPDIR:-/tmp}/ci-changed.XXXXXX")" || exit 2
  trap 'rm -f "$changed_file"' EXIT
  if ! git diff --no-renames --name-only -z "$CI_BASE_SHA" HEAD -- > "$changed_file" 2>/dev/null; then
    if git cat-file -e "$CI_BASE_SHA^{commit}" 2>/dev/null; then exit 2; fi
    git rev-parse --verify --quiet 'HEAD^2^{commit}' >/dev/null || exit 2
    git diff --no-renames --name-only -z HEAD^1 HEAD -- > "$changed_file" || exit 2
  fi
  LC_ALL=C grep -zE -e '^(forge|\.github/workflows/ci\.yml|scripts/ci-(setup|pr)\.sh)$' -e "$2" "$changed_file" >/dev/null
  exit
fi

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
  if [ -n "${GITHUB_PATH:-}" ]; then
    printf '%s\n' /usr/local/bin >> "$GITHUB_PATH"
  fi
}
binary() {
  local d; d="$(mktemp -d)"
  curl -fsSL "${CURL_FLAGS[@]}" -o "$d/$1" "$2"
  echo "$3  $d/$1" | sha256sum --check --strict -
  sudo install -m 0755 "$d/$1" "/usr/local/bin/$1"
}

for t in "$@"; do
  case "$t" in
    forge) ./forge setup ;;
    apt) if ! dpkg -s cmake libboost-dev libclang-dev mold ripgrep >/dev/null 2>&1; then
      retry sudo apt-get update -qq
      retry sudo apt-get install -y -qq cmake libboost-dev libclang-dev mold ripgrep
    fi ;;
    nextest) tool cargo-nextest "$gh/nextest-rs/nextest/releases/download/cargo-nextest-0.9.154/cargo-nextest-0.9.154-x86_64-unknown-linux-gnu.tar.gz" 4168dffaa1d41dd9490c7027e4f59fe654d0a139cebcc96bf418d42c7c4b0e31 ;;
    deny) tool cargo-deny "$gh/EmbarkStudios/cargo-deny/releases/download/0.22.3/cargo-deny-0.22.3-x86_64-unknown-linux-musl.tar.gz" f035cdae94653ba549241b4ef9e442b35649e9f7f5c1ee462381571763a9ff8c ;;
    mdbook) tool mdbook "$gh/rust-lang/mdBook/releases/download/v0.5.4/mdbook-v0.5.4-x86_64-unknown-linux-gnu.tar.gz" 3f28de05dafca9d0f2eab99c662116b0e37b89b1d96a08f8f430b9eeae958cd7 ;;
    fuzz) tool cargo-fuzz "$gh/rust-fuzz/cargo-fuzz/releases/download/0.13.2/cargo-fuzz-0.13.2-x86_64-unknown-linux-musl.tar.gz" b5b704018b63e0f151c17a057ac53b5111e1db545d1b9f72fee79f08a545931c ;;
    helm) tool helm "https://get.helm.sh/helm-v4.3.3-linux-amd64.tar.gz" 6cdf79e68da335e67f615c89c9ff090ff4733dbfef5ee8fd5f93ffbdd7460656 ;;
    kind) binary kind "$gh/kubernetes-sigs/kind/releases/download/v0.33.0/kind-linux-amd64" aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d ;;
    kubeconform) tool kubeconform "$gh/yannh/kubeconform/releases/download/v0.8.0/kubeconform-linux-amd64.tar.gz" 9bc2bffbf71f261128533edaf912153948b7ff238f9a531ae6d34466ec287883 ;;
    corpus) checkout="${FUZZ_CORPUS_CHECKOUT:-/tmp/fuzz-corpus}"
      corpus_url="$gh/gosuda/bitcoin-rs-fuzz-corpus.git"
      owned="$checkout/.git/bitcoin-rs-ci-corpus"
      if [ -d "$checkout/.git" ]; then
        [ -f "$owned" ] || { echo "refusing to reset a fuzz corpus checkout this script did not clone: $checkout" >&2; exit 2; }
        [ "$(git -C "$checkout" remote get-url origin)" = "$corpus_url" ] || { echo "refusing to reset a fuzz corpus checkout with a foreign origin: $checkout" >&2; exit 2; }
        corpus_status="$(git -C "$checkout" status --porcelain)" || { echo "refusing to reset a fuzz corpus checkout with unreadable status: $checkout" >&2; exit 2; }
        [ -z "$corpus_status" ] || { echo "refusing to reset a fuzz corpus checkout with local changes: $checkout" >&2; exit 2; }
        retry git -C "$checkout" fetch -q --depth 1 origin HEAD || exit 2
        git -C "$checkout" reset -q --hard FETCH_HEAD || exit 2
      else
        retry git clone -q --depth 1 "$corpus_url" "$checkout" || exit 2
        touch "$owned" || exit 2
      fi ;;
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
