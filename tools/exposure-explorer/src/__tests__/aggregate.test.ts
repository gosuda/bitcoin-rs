import { describe, expect, it } from 'vitest';
import { parseOptionalLiveMainnet } from '../data/datasets';
import { BUILTIN_DATASETS } from './fixtures';
import regtest200 from './fixtures/regtest-200-full.json';
import {
  aggregateByScriptType,
  buildTreemapData,
  extractShareableSearchParams,
  filterRows,
  parseInitialViewState,
  sumRows,
} from '../lib/aggregate';
import { CensusContractError, parseCensusReport } from '../lib/contract';
import { buildBreakdownCsv } from '../lib/export';
import { CANONICAL_SCRIPT_TYPES } from '../types/census';
import type { CensusRow } from '../types/census';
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
    expect(aggs.length).toBe(CANONICAL_SCRIPT_TYPES.length);

    const p2pkhOnlyRows: CensusRow[] = sample.report.rows.filter(
      (row) => row.output_type === 'p2pkh',
    );
    const p2pkhOnlyWithZero = aggregateByScriptType(p2pkhOnlyRows, true);
    expect(p2pkhOnlyWithZero.length).toBe(CANONICAL_SCRIPT_TYPES.length);
    const p2pk = p2pkhOnlyWithZero.find((a) => a.scriptType === 'p2pk')!;
    expect(p2pk.total).toEqual({ outputs: 0n, sats: 0n });
    expect(aggregateByScriptType(p2pkhOnlyRows, false).length).toBe(1);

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
      'TOTAL,ALL,ALL,ALL,1000,100.00%,100000000000,1000.00000000,100.00%',
    );
  });

  it.each([
    ['equals', '=', "'"],
    ['plus', '+', "'"],
    ['minus', '-', "'"],
    ['at sign', '@', "'"],
    ['tab', '\t', "'"],
    ['carriage return', '\r', "'"],
    ['ordinary text', 'x', ''],
  ])('exports a script type starting with %s as one inert CSV cell', (_name, prefix, marker) => {
    const outputType = `${prefix}1+2,"example"`;
    const report = parseCensusReport({
      ...regtest200,
      rows: [{ ...regtest200.rows[0], output_type: outputType }],
    });
    const [, dataRow] = buildBreakdownCsv(report).split('\n');
    const [, csvCell] = /^(?:[^,]*,){5}"((?:[^"]|"")*)",EXPOSED_ON_SPEND,none,/.exec(dataRow) ?? [];
    expect(csvCell?.replaceAll('""', '"')).toBe(`${marker}${outputType}`);
  });

  it('keeps zero-weight rows in independent branch totals across metrics', () => {
    const rows: CensusRow[] = [
      {
        output_type: 'p2wsh',
        level: 'EXPOSED_ON_SPEND',
        source: 'none',
        outputs: 1n,
        sats: 100n,
        p2mr_pre_activation: false,
      },
      {
        output_type: 'p2wsh',
        level: 'EXPOSED_ON_SPEND',
        source: 'none',
        outputs: 10n,
        sats: 0n,
        p2mr_pre_activation: false,
      },
    ];

    const [satsBranch] = buildTreemapData(rows, 'sats');
    expect(satsBranch.outputs).toBe(11n);
    expect(satsBranch.sats).toBe(100n);
    expect(satsBranch.value).toBe(100);
    expect(satsBranch.children).toHaveLength(1);

    const [outputsBranch] = buildTreemapData(rows, 'outputs');
    expect(outputsBranch.value).toBe(11);
    expect(outputsBranch.outputs).toBe(11n);
    expect(outputsBranch.sats).toBe(100n);
    expect(outputsBranch.children).toHaveLength(2);

    expect(buildTreemapData([rows[1]], 'sats')).toEqual([]);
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

    expect(() => parseOptionalLiveMainnet('not-json')).toThrow(CensusContractError);
    const ok = parseOptionalLiveMainnet(
      JSON.stringify({
        ...SYNTHETIC_LEGACY_SCHEMA_SAMPLE,
        network: 'mainnet',
        height: 965000,
      }),
    );
    expect(ok?.id).toBe('live-mainnet-965000');
    expect(ok?.report.network).toBe('mainnet');
    expect(ok?.reproduceCommand).toContain('--blocks <block-export.hex>');

    const withSnapshot = parseOptionalLiveMainnet(
      JSON.stringify({
        ...SYNTHETIC_LEGACY_SCHEMA_SAMPLE,
        network: 'mainnet',
        height: 965000,
        history_complete: false,
        snapshot: {
          format: 'core-v2',
          hash_serialized_3:
            SYNTHETIC_LEGACY_SCHEMA_SAMPLE.hash_serialized_3,
          total: SYNTHETIC_LEGACY_SCHEMA_SAMPLE.total,
        },
      }),
    );
    expect(withSnapshot?.reproduceCommand).toContain(
      '--snapshot <snapshot-file>',
    );
    expect(withSnapshot?.reproduceCommand).toContain(
      '--snapshot-format core-v2',
    );
    expect(withSnapshot?.reproduceCommand).toContain(
      `--utxo-hash ${SYNTHETIC_LEGACY_SCHEMA_SAMPLE.hash_serialized_3}`,
    );
  });
});
