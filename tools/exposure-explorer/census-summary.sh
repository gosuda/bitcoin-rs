#!/bin/sh
set -eu

report=/srv/mainnet-census/census.json
template=/usr/share/nginx/index.template.html
page=/usr/share/nginx/html/index.html

cp "$template" "$page"

fields=$(jq -r '
  def is_nonneg_safe_int:
    if type != "number" then false
    else . == floor and . >= 0 and . <= 9007199254740991
    end;
  select(type == "object")
  | select(.network == "mainnet")
  | select((has("schema_version") | not) or .schema_version == "bip362-census.v1")
  | select(.history_complete | type == "boolean")
  | select(.height | is_nonneg_safe_int)
  | select(.total | type == "object")
  | select(.total.sats | is_nonneg_safe_int)
  | select(.total.outputs | is_nonneg_safe_int)
  | select(.by_level | type == "object")
  | select(
      (.by_level | keys)
      == ["EXPOSED_AT_REST", "EXPOSED_ON_SPEND", "NOT_EXPOSED", "UNDETERMINED"]
    )
  | select(
      [
        .by_level.EXPOSED_AT_REST,
        .by_level.EXPOSED_ON_SPEND,
        .by_level.NOT_EXPOSED,
        .by_level.UNDETERMINED
      ]
      | map(
          if type == "object"
          then (.sats | is_nonneg_safe_int) and (.outputs | is_nonneg_safe_int)
          else false
          end
        )
      | all
    )
  | select(
      (
        .by_level.EXPOSED_AT_REST.sats
        + .by_level.EXPOSED_ON_SPEND.sats
        + .by_level.NOT_EXPOSED.sats
        + .by_level.UNDETERMINED.sats
      )
      == .total.sats
    )
  | select(
      (
        .by_level.EXPOSED_AT_REST.outputs
        + .by_level.EXPOSED_ON_SPEND.outputs
        + .by_level.NOT_EXPOSED.outputs
        + .by_level.UNDETERMINED.outputs
      )
      == .total.outputs
    )
  | [
      .height,
      .total.sats,
      .total.outputs,
      .by_level.EXPOSED_AT_REST.sats,
      .by_level.EXPOSED_AT_REST.outputs,
      .history_complete
    ]
  | map(tostring)
  | join(" ")
' "$report" 2>/dev/null) || fields=""

if ! printf '%s\n' "$fields" | grep -Eq '^[0-9]{1,16}( [0-9]{1,16}){4} (true|false)$'; then
  printf 'census-summary: no usable mainnet report at %s, serving the page without figures\n' "$report"
  exit 0
fi

IFS=' ' read -r height total_sats total_outputs at_rest_sats at_rest_outputs history_complete <<EOF
$fields
EOF

if [ "$total_sats" -eq 0 ] || [ "$total_sats" -gt 2100000000000000 ] || [ "$at_rest_sats" -gt "$total_sats" ] || [ "$at_rest_outputs" -gt "$total_outputs" ]; then
  printf '%s\n' 'census-summary: report totals are out of range, serving the page without figures'
  exit 0
fi

group_thousands() {
  printf '%s\n' "$1" | sed -E -e ':a' -e 's/([0-9])([0-9]{3})(,|$)/\1,\2\3/' -e 'ta'
}

percent_whole=$((at_rest_sats * 100 / total_sats))
percent_rest=$((at_rest_sats * 100 % total_sats))
basis_points=$((percent_whole * 100 + (percent_rest * 100 + total_sats / 2) / total_sats))
percent=$(printf '%d.%02d' $((basis_points / 100)) $((basis_points % 100)))

at_rest_btc=$((at_rest_sats / 100000000))
total_btc=$((total_sats / 100000000))
height_text=$(group_thousands "$height")
at_rest_btc_text=$(group_thousands "$at_rest_btc")
total_btc_text=$(group_thousands "$total_btc")
at_rest_outputs_text=$(group_thousands "$at_rest_outputs")

history_qualifier=""
if [ "$history_complete" = "false" ]; then
  history_qualifier=" Because the available history is incomplete, the exposed-at-rest figures are a lower bound from snapshot-only evidence."
fi

fragments=$(mktemp -d)

cat > "$fragments/summary.html" <<EOF
      <p>
        At block $height_text, $at_rest_btc_text BTC sits behind public keys that are already
        visible on-chain. That is $percent% of the $total_btc_text BTC in the UTXO set, held in
        $at_rest_outputs_text unspent outputs.$history_qualifier
      </p>
EOF

cat > "$fragments/structured-data.html" <<EOF
    <script type="application/ld+json">
      {
        "@context": "https://schema.org",
        "@type": "Dataset",
        "name": "Bitcoin Exposure Map, mainnet block $height",
        "description": "BIP 362 draft census of the bitcoin whose public keys are already visible on-chain. At block $height_text, $at_rest_btc_text BTC is exposed at rest, $percent% of the $total_btc_text BTC in the UTXO set.$history_qualifier",
        "url":"/",
        "creator": {
          "@type": "Organization",
          "name": "bitcoin-rs",
          "url": "https://github.com/gosuda/bitcoin-rs"
        },
        "isBasedOn": "https://github.com/gosuda/bitcoin-rs/tree/dev/tools/exposure-census",
        "distribution": {
          "@type": "DataDownload",
          "encodingFormat": "application/json",
          "contentUrl": "/mainnet/census.json"
        },
        "variableMeasured": [
          { "@type": "PropertyValue", "name": "Block height", "value": $height },
          {
            "@type": "PropertyValue",
            "name": "Bitcoin exposed at rest",
            "value": $at_rest_btc,
            "unitText": "BTC"
          },
          {
            "@type": "PropertyValue",
            "name": "Share of UTXO set value exposed at rest",
            "value": $percent,
            "unitText": "percent"
          },
          {
            "@type": "PropertyValue",
            "name": "Unspent outputs exposed at rest",
            "value": $at_rest_outputs
          }
        ]
      }
    </script>
EOF

sed \
  -e "/<!-- census-summary -->/r $fragments/summary.html" \
  -e "/<!-- census-structured-data -->/r $fragments/structured-data.html" \
  "$template" > "$page"
rm -r "$fragments"

printf 'census-summary: wrote block %s figures into the page\n' "$height"
