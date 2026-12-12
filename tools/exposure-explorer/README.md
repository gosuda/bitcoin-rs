# Bitcoin Exposure Map by bitcoin-rs

A mainnet viewer for anchored reports from [exposure-census](../exposure-census/README.md).

The page opens with the bitcoin that is exposed at rest, as a BTC total, a share of the UTXO set and a USD estimate. A map of 1,000 tiles shows where that exposure comes from: P2PK outputs, reused addresses, Taproot, other exposed scripts, hidden until spent, not exposed, and undetermined. Each tile is 0.1% of the report total. **Share** builds a 1200 × 675 image of the same figures and a prefilled post. The top bar, the verification card, the footer and the share image carry the bitcoin-rs logo and link to the repository.

Below that, the census section shows exposure shares, a filterable treemap and a sortable script table. Open **About this data** for coverage, methodology, legacy comparisons and exports. The bar chart is optional.

The USD estimate uses the current price from the public mempool.space API. Without a response from that API the page hides the estimate. Fonts ship with the bundle.

The app loads /mainnet/census.json on startup. Without a report, the app shows an empty state. Regtest and testnet reports are rejected.

For the container, mount a directory containing census.json at /srv/mainnet-census. The optional /api/node-status.json endpoint reads /srv/node-status/node-status.json.

## Link previews

The page declares /mainnet/og.png as its preview image. Open **Share**, choose **Download image** and save the file as og.png beside census.json. Replace it whenever the report changes.

Preview crawlers need an absolute image URL. The container rewrites the image path with the scheme and host of each request, so the same image works on any domain. The proxy in front of the container must pass the public Host header and set X-Forwarded-Proto.

With [portal](https://github.com/gosuda/portal-tunnel), expose the container through an HTTP route, for example portal expose --http-route /=http://127.0.0.1:8080 --name exposure-map. The route sets X-Forwarded-Proto, and --name keeps the URL stable across restarts. A plain portal expose 8080 forwards the raw stream without that header, so the image URL falls back to http and previews fail.

## Search and AI crawlers

Many crawlers read the HTML without running JavaScript. index.html therefore carries a text version of the page inside the root element, which the app replaces when it starts.

When the container starts, census-summary.sh reads census.json and writes the block height, the BTC exposed at rest, its share of the UTXO set and the output count into that text and into a schema.org Dataset block. Restart the container after replacing the report. Without a valid mainnet report the page keeps the text without figures.

nginx serves robots.txt and sitemap.xml for the request host, sets the canonical URL the same way, compresses HTML, CSS, JavaScript, JSON, and SVG responses and answers unknown paths with 404.

## Development

Use Node.js 26 LTS. The supported versions are Node.js 22.12 or later in the 22.x line, 24.x, and 26 or newer. Node.js 20 is not supported.

Run npm ci, npm run typecheck, npm test and npm run build from this directory. Run npm run preview to serve the production bundle.

Build the container with docker build -t bitcoin-rs-exposure-explorer tools/exposure-explorer from the repository root. Mount reports read-only and publish container port 80 on a local port, for example `127.0.0.1:8080:80`.

## Report validation

Rust owns script classification. The frontend checks bip362-census.v1 reports and accepts older unversioned reports through its compatibility path. It uses BigInt for integer satoshi and output accounting and checks row, level and snapshot totals before display. Tooltip labels escape text taken from the report.

Regtest reports and the synthetic schema sample stay under src/__tests__/fixtures/. They provide test inputs and are not part of the dashboard bundle.
