# Bitcoin Exposure Map by bitcoin-rs

A mainnet viewer for anchored reports from [exposure-census](../exposure-census/README.md).

The page opens with the bitcoin that is exposed at rest, as a BTC total, a share of the UTXO set and a USD estimate. A map of 1,000 tiles shows where that exposure comes from: P2PK outputs, reused addresses, Taproot and other exposed scripts. Each tile is 0.1% of the report total. **Share** builds a 1200 × 675 image of the same figures and a prefilled post. The top bar, the verification card, the footer and the share image carry the bitcoin-rs logo and link to the repository.

Below that, the census section shows exposure shares, a filterable treemap and a sortable script table. Open **About this data** for coverage, methodology, legacy comparisons and exports. The bar chart is optional.

The USD estimate uses the current price from the public mempool.space API. Without a response from that API the page hides the estimate. Fonts ship with the bundle.

The app loads /mainnet/census.json on startup. Without a report, the app shows an empty state. Regtest and testnet reports are rejected.

For the container, mount a directory containing census.json at /srv/mainnet-census. The optional /api/node-status.json endpoint reads /srv/node-status/node-status.json.

## Link previews

The page declares /mainnet/og.png as its preview image. Open **Share**, choose **Download image** and save the file as og.png beside census.json. Replace it whenever the report changes.

Preview crawlers need an absolute image URL. The container rewrites the image path with the scheme and host of each request, so the same image works on any domain. The proxy in front of the container must pass the public Host header and set X-Forwarded-Proto.

With [portal](https://github.com/gosuda/portal-tunnel), expose the container through an HTTP route, for example portal expose --http-route /=http://127.0.0.1:8080 --name exposure-map. The route sets X-Forwarded-Proto, and --name keeps the URL stable across restarts. A plain portal expose 8080 forwards the raw stream without that header, so the image URL falls back to http and previews fail.

## Development

Run npm ci, npm run typecheck, npm test and npm run build from this directory. Run npm run preview to serve the production bundle.

Build the container with docker build -t bitcoin-rs-exposure-explorer tools/exposure-explorer from the repository root. Mount reports read-only and publish port 80 on a local port.

## Report validation

Rust owns script classification. The frontend checks bip362-census.v1 reports and accepts older unversioned reports through its compatibility path. It uses BigInt for integer satoshi and output accounting and checks row, level and snapshot totals before display. Tooltip labels escape uploaded text.

Regtest reports and the synthetic schema sample stay under src/__tests__/fixtures/. They provide test inputs and are not part of the dashboard bundle.
