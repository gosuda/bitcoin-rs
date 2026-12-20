#!/usr/bin/env bash
set -euo pipefail
trap 'exit 130' INT
trap 'exit 143' TERM

cd "$(dirname "${BASH_SOURCE[0]}")/../docs/lean"
: "${AENEAS_LEAN_PATH:?set the library path from the pinned Aeneas Lean backend}"
version=$(<lean-toolchain)
if [[ $(lean --version) != "Lean (version ${version##*:v},"* ]]; then
  printf 'Expected %s in docs/lean\n' "$version" >&2
  exit 1
fi

out=$(mktemp -d)
trap 'rm -rf -- "${out:?temporary Lean output directory}"' EXIT
export LEAN_PATH="$out:$AENEAS_LEAN_PATH"
modules=(
  Primitives.Varint Utxo.Compress Mempool.FeeDiagram
  Extracted.consensus.BitcoinRsConsensus
  Extracted.mempool.BitcoinRsMempool
  Extracted.storage.BitcoinRsStorage
  Bridges.Varint Bridges.CompressAmount Bridges.FeeDiagram
  Bridges.Rate Bridges.Encoding Bridges.Decoding Bridges.Compress Bridges.Decompress
)
for module in "${modules[@]}"; do
  source=${module//.//}
  mkdir -p "$out/${source%/*}"
  lean -DwarningAsError=true -o "$out/$source.olean" "$source.lean"
done
leanchecker -v "${modules[@]}"
