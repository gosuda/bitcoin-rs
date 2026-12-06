# Bitcoin Exposure Map (`tools/exposure-explorer`)

Standalone TypeScript visualization interface for BIP 362 v0.8.0 public-key exposure reports produced by [`tools/exposure-census`](../exposure-census/README.md).

## Architecture & Guarantees

- **Rust remains the sole classifier**: TypeScript never parses Bitcoin scripts or reimplements BIP 362 classification. It validates and aggregates anchored reports emitted by `exposure-census`.
- **Schema boundary (`src/lib/contract.ts`)**:
  - Enforces `schema_version = "bip362-census.v1"`, while supporting earlier unversioned `exposure-census` JSON reports via an explicit compatibility normalization path (`unversioned_compat`).
  - Preserves exact integer satoshi and UTXO accounting using `BigInt`, verifying that `rows`, `by_level`, `total`, `snapshot.total`, and `legacy` reconcile before rendering.
- **Bundled fixtures**:
  - `regtest-200-full.json`: Actual Rust `exposure-census` output for Core regtest 200 with complete active-chain history (`200` P2WSH outputs / `872,500,000,000` sats classified as `EXPOSED_ON_SPEND`).
  - `regtest-200-snapshot.json`: Actual Rust `exposure-census` output for Core regtest 200 snapshot-only mode (`200` outputs / `872,500,000,000` sats classified as `UNDETERMINED`).
  - `regtest-102-p2pk.json`: Actual Rust `exposure-census` output for `tools/p2pk-scan/examples/regtest-p2pk.blocks.hex` demonstrating multi-type & mixed direct/historical disclosures.
  - `sampleSchemaDemo.ts`: Explicitly labeled `[SAMPLE FIXTURE — NOT MAINNET DATA]` demonstrating all script types and the optional `legacy` comparison section without fabricating mainnet values.

## Development & Verification

```sh
cd tools/exposure-explorer
npm ci
npm run typecheck
npm test
npm run build
```

To serve the static production build locally:

```sh
npm run preview
```

Or build and run via Docker:

```sh
docker build -t bitcoin-rs-exposure-explorer tools/exposure-explorer
docker run --rm -p 127.0.0.1:8084:80 bitcoin-rs-exposure-explorer
```
