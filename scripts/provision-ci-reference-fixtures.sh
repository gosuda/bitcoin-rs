#!/usr/bin/env bash
# Provision one external proof lane. Normal node tests need Core, not Java.
# Linux-lane fixtures only: native Windows runs provision the pinned Core
# through scripts/install-bitcoind.sh (it selects the win64 archive).
set -euo pipefail
if [[ -n "${PYTHON:-}" && "${PYTHON}" == */* && "${PYTHON}" != /* ]]; then
  PYTHON="$PWD/${PYTHON}"
fi
cd "$(dirname "$0")/.."

mode="${1:-}"
case "$mode" in
  core|formal) ;;
  *) echo "usage: $0 {core|formal}" >&2; exit 2 ;;
esac

# resolve_reference_identity.py carries its own manifest reader for
# interpreters without tomllib; probe any Python >=3.6 (versioned first,
# since the system python3 on macOS predates tomllib). The formal lane's
# check_models.py imports tomllib unconditionally, so its probe requires
# that instead.
if [[ "$mode" == formal ]]; then
  probe='import tomllib'
  hint='a Python interpreter with tomllib is required'
else
  probe='import sys; sys.exit(sys.version_info < (3, 6))'
  hint='a Python >=3.6 interpreter is required'
fi
PYTHON="${PYTHON:-}"
if [[ -z "$PYTHON" ]]; then
  for candidate in python3.13 python3.12 python3.11 python3.10 python3.9 python3.8 python3.7 python3.6 python3; do
    if command -v "$candidate" >/dev/null 2>&1 && "$candidate" -c "$probe" 2>/dev/null; then
      PYTHON="$candidate"
      break
    fi
  done
fi
[[ -n "$PYTHON" ]] || { echo "$hint" >&2; exit 1; }
"$PYTHON" -c "$probe" 2>/dev/null || { echo "$hint" >&2; exit 1; }

# Exact-match digest gate; stock macOS ships shasum, not sha256sum.
sha256_check() {
  local got
  if command -v sha256sum >/dev/null 2>&1; then
    got="$(sha256sum < "$2" | awk '{print $1}')"
  else
    got="$(shasum -a 256 < "$2" | awk '{print $1}')"
  fi
  [[ "$got" == "$1" ]] || { printf 'sha256 mismatch for %s\n' "$2" >&2; exit 1; }
}

retry() {
  local attempt
  for attempt in 1 2 3; do
    if "$@"; then
      return 0
    fi
    if [[ "$attempt" -lt 3 ]]; then
      sleep "${CI_RETRY_DELAY:-2}"
    fi
  done
  return 1
}

# resolve_reference_identity.py is the single owner of the fixture identity
# tuple. Capturing stdout propagates the interpreter's exit status; the
# while-read keeps this working under the bash 3.2 that still ships with
# macOS (no mapfile, no heredoc inside a substitution — bash 3.2 cannot
# parse that).
identity_text="$("$PYTHON" scripts/resolve_reference_identity.py "$mode" .)" || exit 1
identity=()
while IFS= read -r line; do identity+=("$line"); done <<< "$identity_text"
[[ "${#identity[@]}" -eq 5 ]] || { echo "incomplete fixture identity" >&2; exit 1; }
version="${identity[0]}"
archive="${identity[1]}"
archive_hash="${identity[2]}"
binary_hash="${identity[3]}"
expected_version="${identity[4]}"
download="target/ci-reference-downloads/$archive"
mkdir -p "$(dirname "$download")"

if [[ "$mode" == core ]]; then
  url="https://bitcoincore.org/bin/bitcoin-core-$version/$archive"
  install="target/reference-core-$version"
  binary="$install/bitcoin-$version/bin/bitcoind"
else
  url="https://github.com/apalache-mc/apalache/releases/download/v$version/$archive"
  install="target/tools/apalache-$version"
  binary="$install/bin/apalache-mc"
  export JAVA_HOME="${JAVA_HOME_25_X64:-${JAVA_HOME:?set JAVA_HOME for the formal lane}}"
  [[ -x "$JAVA_HOME/bin/java" ]] || { echo "Java executable missing" >&2; exit 1; }
  register_version="$("$PYTHON" scripts/resolve_reference_identity.py java .)" || exit 1
  observed="$("$JAVA_HOME/bin/java" -XshowSettings:properties -version 2>&1)" || {
    printf '%s\n' "$observed" >&2
    printf '%s\n' "Java version probe failed" >&2
    exit 1
  }
  observed_versions=()
  while IFS= read -r value; do observed_versions+=("$value"); done < <(
    printf '%s\n' "$observed" | sed -n 's/^[[:space:]]*java\.runtime\.version[[:space:]]*=[[:space:]]*//p'
  )
  [[ "${#observed_versions[@]}" -eq 1 ]] || {
    printf '%s\n' "Java runtime version property missing or ambiguous" >&2
    exit 1
  }
  observed_version="${observed_versions[0]%-LTS}"
  [[ -n "$observed_version" && -n "$register_version" ]] || {
    printf '%s\n' "Java identity missing: observed '${observed_version:-none}' vs register '${register_version:-none}'" >&2
    exit 1
  }
  [[ "$observed_version" == "$register_version" ]] || {
    printf '%s\n' "Java version mismatch: selected JDK ${observed_version}, register ${register_version}" >&2
    exit 1
  }
  export PATH="$JAVA_HOME/bin:$PATH"
  if [[ -n "${GITHUB_ENV:-}" ]]; then
    printf 'JAVA_HOME=%s\n' "$JAVA_HOME" >> "$GITHUB_ENV"
  fi
  if [[ -n "${GITHUB_PATH:-}" ]]; then
    printf '%s\n' "$JAVA_HOME/bin" >> "$GITHUB_PATH"
  fi
fi

retry curl --proto '=https' --tlsv1.2 --fail --location --silent --show-error --retry 4 --retry-delay 4 --retry-max-time 600 --max-time 600 --connect-timeout 10 --speed-limit 1024 --speed-time 30 --output "$download" "$url"
sha256_check "$archive_hash" "$download"
# Only the named, ignored fixture install is replaced, after archive custody.
rm -rf -- "$install"
if [[ "$mode" == core ]]; then
  mkdir -p "$install"
  tar --extract --gzip --file "$download" --directory "$install"
  sha256_check "$binary_hash" "$binary"
  probe="$(mktemp -d target/ci-reference-downloads/core-version.XXXXXX)"
  trap 'rm -rf -- "$probe"' EXIT
  # The probe result is the version report, so capture stderr too; without a
  # failure branch set -e would exit silently with the child code.
  actual_version="$("$binary" "-datadir=$probe" -version 2>&1)" || {
    printf '%s\n' "$actual_version" >&2
    printf '%s\n' "Core version probe failed" >&2
    exit 1
  }
  [[ "${actual_version%%$'\n'*}" == "$expected_version" ]] || {
    printf '%s\n' "Core version mismatch: expected ${expected_version}, got:" >&2
    printf '%s\n' "$actual_version" >&2
    exit 1;
  }
else
  mkdir -p "$(dirname "$install")"
  unzip -q "$download" -d "$(dirname "$install")"
  sha256_check "$binary_hash" "$install/lib/apalache.jar"
  APALACHE_HOME="$install" "$PYTHON" scripts/check_models.py --check-only
fi
printf 'Provisioned %s\n' "$binary"
