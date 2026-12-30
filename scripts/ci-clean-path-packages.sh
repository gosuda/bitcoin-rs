#!/usr/bin/env bash
set -euo pipefail

[[ $# -ge 1 ]] || exit 2
manifest=$1
shift

cargo metadata --locked --format-version 1 --manifest-path "$manifest" |
  python3 -c 'import json, pathlib, sys; root = pathlib.Path.cwd(); data = json.load(sys.stdin); print("\n".join(arg for package in data["packages"] if pathlib.Path(package["manifest_path"]).is_relative_to(root) for arg in ("-p", package["name"])))' |
  xargs -r cargo clean --locked --manifest-path "$manifest" "$@"
