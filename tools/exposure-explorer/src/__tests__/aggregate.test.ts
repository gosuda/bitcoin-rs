import { describe, expect, it } from 'vitest';
import { parseOptionalLiveMainnet } from '../data/datasets';
import { BUILTIN_DATASETS } from './fixtures';
import {
  aggregateByScriptType,
  buildTreemapData,
  extractShareableSearchParams,
  filterRows,
  parseInitialViewState,
  sumRows,
} from '../lib/aggregate';
import { buildBreakdownCsv } from '../lib/export';
import { SYNTHETIC_LEGACY_SCHEMA_SAMPLE } from './fixtures/sampleSchemaDemo';

describe('exposure aggregation and regtest fixture reconciliation', () => {
  it('rejects non-mainnet reports at the live mainnet boundary', () => {
    const fixture = BUILTIN_DATASETS[0].rawJson;
    expect(parseOptionalLiveMainnet(JSON.stringify(fixture))).toBeNull();
  });

  it('verifies actual Rust Core regtest-200 full vs snapshot classifications', () => {
    const full = BUILTIN_DATASETS.find((d) => d.id === 'regtest-200-full')!;
    const snapshot = BUILTIN_DATASETS.find(
      (d) => d.id === 'regtest-200-snapshot',
    )!;

    expect(full.report.history_complete).toBe(true);
    expect(full.report.total.outputs).toBe(200n);
    expect(full.report.total.sats).toBe(872_500_000_000n);
    expect(full.report.by_level.EXPOSED_ON_SPEND).toEqual({
      outputs: 200n,
      sats: 872_500_000_000n,
    });
    expect(full.report.rows[0].output_type).toBe('p2wsh');

    expect(snapshot.report.history_complete).toBe(false);
    expect(snapshot.report.total.outputs).toBe(200n);
    expect(snapshot.report.total.sats).toBe(872_500_000_000n);
    expect(snapshot.report.by_level.UNDETERMINED).toEqual({
      outputs: 200n,
      sats: 872_500_000_000n,
    });
  });

  it('aggregates direct vs historical disclosures, zero categories, and CSV reconciliation', () => {
    const sample = BUILTIN_DATASETS.find(
      (d) => d.id === 'sample-legacy-schema-demo',
    )!;
    const aggs = aggregateByScriptType(sample.report.rows, true);
    expect(aggs.length).toBeGreaterThanOrEqual(9);

    const p2pkh = aggs.find((a) => a.scriptType === 'p2pkh')!;
    expect(p2pkh.historicalExposedAtRest.outputs).toBe(80n);
    expect(p2pkh.directExposedAtRest.outputs).toBe(0n);
    expect(p2pkh.byLevel.EXPOSED_ON_SPEND.outputs).toBe(220n);

    const treemap = buildTreemapData(sample.report.rows, 'sats');
    const treemapSats = treemap.reduce((acc, b) => acc + b.sats, 0n);
    expect(treemapSats).toBe(sample.report.total.sats);

    const filtered = filterRows(sample.report.rows, {
      level: 'EXPOSED_AT_REST',
      scriptType: 'ALL',
      source: 'direct',
    });
    expect(sumRows(filtered)).toEqual({
      outputs: 230n,
      sats: 32_000_000_000n,
    });

    const csv = buildBreakdownCsv(sample.report);
    expect(csv).toContain(
      'TOTAL,ALL,ALL,false,1000,100.00%,100000000000,1000.00000000,100.00%',
    );
  });

  it('round-trips shareable URL state and optional live mainnet probe parsing', () => {
    const query = extractShareableSearchParams('regtest-102-p2pk', 'outputs', {
      level: 'EXPOSED_AT_REST',
      scriptType: 'p2pk',
      source: 'direct',
    });
    const parsed = parseInitialViewState(`?${query}`);
    expect(parsed).toEqual({
      datasetId: 'regtest-102-p2pk',
      metric: 'outputs',
      filter: {
        level: 'EXPOSED_AT_REST',
        scriptType: 'p2pk',
        source: 'direct',
      },
    });

    expect(parseOptionalLiveMainnet('not-json')).toBeNull();
    const ok = parseOptionalLiveMainnet(
      JSON.stringify({
        ...SYNTHETIC_LEGACY_SCHEMA_SAMPLE,
        network: 'mainnet',
        height: 965000,
      }),
    );
    expect(ok?.provenanceKind).toBe('independent_mainnet');
    expect(ok?.id).toBe('live-mainnet-965000');
  });
});
