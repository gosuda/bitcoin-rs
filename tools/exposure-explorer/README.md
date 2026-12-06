# Bitcoin Exposure Map

A mainnet viewer for anchored reports from [exposure-census](../exposure-census/README.md).

The page opens with the bitcoin that is exposed at rest, as a BTC total, a share of the UTXO set and a USD estimate. A map of 1,000 tiles shows where that exposure comes from: P2PK outputs, reused addresses, Taproot and other exposed scripts. Each tile is 0.1% of the report total. **Share** builds a 1200 × 675 image of the same figures and a prefilled post.

Below that, the census section shows exposure shares, a filterable treemap and a sortable script table. Open **About this data** for coverage, methodology, legacy comparisons and exports. The bar chart is optional.

The USD estimate uses the current price from the public mempool.space API. Without a response from that API the page hides the estimate. Fonts ship with the bundle.

The app loads /mainnet/census.json on startup. Without a report, the app shows an empty state. Regtest and testnet reports are rejected.

For the container, mount a directory containing census.json at /srv/mainnet-census. The optional /api/node-status.json endpoint reads /srv/node-status/node-status.json.

## Development

Run npm ci, npm run typecheck, npm test and npm run build from this directory. Run npm run preview to serve the production bundle.

Build the container with docker build -t bitcoin-rs-exposure-explorer tools/exposure-explorer from the repository root. Mount reports read-only and publish port 80 on a local port.

## Report validation

Rust owns script classification. The frontend checks bip362-census.v1 reports and accepts older unversioned reports through its compatibility path. It uses BigInt for integer satoshi and output accounting and checks row, level and snapshot totals before display. Tooltip labels escape uploaded text.

Regtest reports and the synthetic schema sample stay under src/__tests__/fixtures/. They provide test inputs and are not part of the dashboard bundle.
