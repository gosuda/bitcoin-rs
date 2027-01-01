#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
if (( $# > 1 )); then
    echo "usage: scripts/check_verificable.sh [new-proof-directory]" >&2
    exit 2
fi
if [[ $(cargo verificable --version) != 'verificable 0.4.0' ]]; then
    echo "Install Verificable 0.4.0 first." >&2
    exit 2
fi
work=$(mktemp -d)
work=$(cd "$work" && pwd -P)
trap 'rm -rf "$work"' EXIT

cargo test --locked -p bitcoin-rs-consensus --test suite -- adversarial_consensus::transaction_model_checks_ | tee "$work/tests"
for rule in script_size maturity finality; do
    grep -Fxq "test adversarial_consensus::transaction_model_checks_$rule ... ok" "$work/tests"
done

(
    unset ELAN_TOOLCHAIN
    cd docs/lean
    mkdir -p "$work/Primitives"
    export LEAN_PATH="$work"
    lean -DwarningAsError=true -o "$work/Primitives/VerifyTx.olean" Primitives/VerifyTx.lean
    "$(lean --print-prefix)/bin/leanchecker" -v Primitives.VerifyTx
)

export ELAN_TOOLCHAIN=leanprover/lean4:v4.36.0
awk '
    /^pub\(crate\) fn accepts_script_size\(/ { print "#[hax_lib::ensures(|r| r == (!coinbase || (2 <= length && length <= 100)))]" }
    /^pub\(crate\) fn mature\(/ { print "#[hax_lib::ensures(|r| r == (!coinbase || (created <= spend && spend - created >= 100)))]" }
    /^pub\(crate\) fn final_at\(/ { print "#[hax_lib::ensures(|r| r == (lock == 0 || all_final || (lock < 500000000 && lock < height) || (lock >= 500000000 && lock < cutoff)))]" }
    { print }
' crates/consensus/src/verify_tx_model.rs > "$work/transactions.rs"

for name in accepts_script_size mature final_at; do
    code=0
    cargo verificable test --edition 2024 --pbt --cases 1000 --function "$name" --json "$work/transactions.rs" > "$work/pbt" || code=$?
    jq -e --arg name "$name" '
        select(.status == "tested" and .exit_code == 6) | .targets[]
        | select(.name == $name and .property == "contracts")
        | .methods[] | select(.name == "pbt" and .status == "passed" and .inputs == 1000)
        | {function: $name, inputs}
    ' "$work/pbt" || { cat "$work/pbt" >&2; exit 1; }
    [[ $code == 6 ]]
done

keep=()
if (( $# )); then
    keep=(--keep "$1")
fi
cargo verificable --strict --edition 2024 "${keep[@]}" --json "$work/transactions.rs" | tee "$work/proof"
jq -e '
    .file_verified and .strict and .edition == "2024" and .replayed == 3 and
    ([.targets[].name] | sort) == ["accepts_script_size", "final_at", "mature"] and
    all(.targets[]; .mode == "contracts" and .requires == false)
' "$work/proof" > /dev/null
