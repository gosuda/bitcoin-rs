#!/bin/sh
set -eu

report=/srv/mainnet-census/census.json
template=/usr/share/nginx/index.template.html
page=/usr/share/nginx/html/index.html

cp "$template" "$page"

fields=$(jq -r '
  select(.network == "mainnet")
  | [
      .height,
      .total.sats,
      .total.outputs,
      .by_level.EXPOSED_AT_REST.sats,
      .by_level.EXPOSED_AT_REST.outputs
    ]
  | map(tostring)
  | join(" ")
' "$report" 2>/dev/null) || fields=""

if ! printf '%s\n' "$fields" | grep -Eq '^[0-9]{1,16}( [0-9]{1,16}){4}$'; then
  echo "census-summary: no usable mainnet report at $report, serving the page without figures"
  exit 0
fi

set -- $fields
height=$1
total_sats=$2
at_rest_sats=$4
at_rest_outputs=$5

if [ "$total_sats" -eq 0 ] || [ "$total_sats" -gt 2100000000000000 ] || [ "$at_rest_sats" -gt "$total_sats" ]; then
  echo "census-summary: report totals are out of range, serving the page without figures"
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

fragments=$(mktemp -d)

cat > "$fragments/summary.html" <<EOF
      <p>
        At block $height_text, $at_rest_btc_text BTC sits behind public keys that are already
        visible on-chain. That is $percent% of the $total_btc_text BTC in the UTXO set, held in
        $at_rest_outputs_text unspent outputs.
      </p>
EOF

cat > "$fragments/structured-data.html" <<EOF
    <script type="application/ld+json">
      {
        "@context": "https://schema.org",
        "@type": "Dataset",
        "name": "Bitcoin Exposure Map, mainnet block $height",
        "description": "BIP 362 draft census of the bitcoin whose public keys are already visible on-chain. At block $height_text, $at_rest_btc_text BTC is exposed at rest, $percent% of the $total_btc_text BTC in the UTXO set.",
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

echo "census-summary: wrote block $height figures into the page"
