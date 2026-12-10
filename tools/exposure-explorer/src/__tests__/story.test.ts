import { describe, expect, it } from 'vitest';
import { sumRows } from '../lib/aggregate';
import { parseCensusReport } from '../lib/contract';
import {
  TILE_COUNT,
  allocateTiles,
  buildExposureSegments,
  rowsForSegment,
  segmentOfRow,
} from '../lib/story';
import type { CensusRow } from '../types/census';
import regtest102 from './fixtures/regtest-102-p2pk.json';
import regtest200 from './fixtures/regtest-200-full.json';
import { SYNTHETIC_LEGACY_SCHEMA_SAMPLE } from './fixtures/sampleSchemaDemo';

function row(partial: Partial<CensusRow>): CensusRow {
  return {
    output_type: 'p2pkh',
    level: 'EXPOSED_AT_REST',
    source: 'historical',
    p2mr_pre_activation: false,
    outputs: 1n,
    sats: 1n,
    ...partial,
  };
}

describe('exposure segments', () => {
  it('assigns every row to one segment by level, script type and source', () => {
    expect(segmentOfRow(row({ output_type: 'p2pk', source: 'direct' }))).toBe('p2pk');
    expect(segmentOfRow(row({ output_type: 'p2wpkh', source: 'historical' }))).toBe('reused');
    expect(segmentOfRow(row({ output_type: 'p2tr', source: 'direct' }))).toBe('taproot');
    expect(segmentOfRow(row({ output_type: 'bare_multisig', source: 'direct' }))).toBe(
      'other_at_rest',
    );
    expect(segmentOfRow(row({ level: 'EXPOSED_ON_SPEND', source: 'none' }))).toBe('on_spend');
    expect(segmentOfRow(row({ level: 'NOT_EXPOSED', source: 'none' }))).toBe('not_exposed');
    expect(segmentOfRow(row({ level: 'UNDETERMINED', source: 'none' }))).toBe('undetermined');
  });

  it.each([
    ['regtest 200', regtest200],
    ['regtest 102', regtest102],
    ['synthetic sample', SYNTHETIC_LEGACY_SCHEMA_SAMPLE],
  ])('reconciles %s segments with the report totals and levels', (_name, raw) => {
    const report = parseCensusReport(raw);
    const segments = buildExposureSegments(report.rows);
    const sum = (predicate: (atRest: boolean) => boolean) =>
      segments
        .filter((segment) => predicate(segment.atRest))
        .reduce(
          (acc, segment) => ({
            outputs: acc.outputs + segment.total.outputs,
            sats: acc.sats + segment.total.sats,
          }),
          { outputs: 0n, sats: 0n },
        );
    expect(sum(() => true)).toEqual(report.total);
    expect(sum((atRest) => atRest)).toEqual(report.by_level.EXPOSED_AT_REST);
  });

  it('partitions historical P2PK before reuse and reuse before Taproot in the ledger and drill-down', () => {
    const rows: CensusRow[] = [
      row({ output_type: 'p2pk', source: 'direct', outputs: 1n, sats: 10n }),
      row({ output_type: 'p2pk', source: 'historical', outputs: 2n, sats: 20n }),
      row({ output_type: 'p2tr', source: 'direct', outputs: 4n, sats: 40n }),
      row({ output_type: 'p2tr', source: 'historical', outputs: 8n, sats: 80n }),
      row({ output_type: 'bare_multisig', source: 'direct', outputs: 16n, sats: 160n }),
    ];
    const segments = buildExposureSegments(rows);
    const expected = {
      p2pk: { outputs: 3n, sats: 30n },
      reused: { outputs: 8n, sats: 80n },
      taproot: { outputs: 4n, sats: 40n },
      other_at_rest: { outputs: 16n, sats: 160n },
      on_spend: { outputs: 0n, sats: 0n },
      not_exposed: { outputs: 0n, sats: 0n },
      undetermined: { outputs: 0n, sats: 0n },
    };
    expect(Object.fromEntries(segments.map(({ id, total }) => [id, total]))).toEqual(expected);
    for (const { id } of segments) {
      expect(sumRows(rowsForSegment(rows, id))).toEqual(expected[id]);
    }
  });
});

describe('tile allocation', () => {
  it('gives every tile to the only nonzero weight', () => {
    expect(allocateTiles([0n, 872_500_000_000n, 0n], TILE_COUNT)).toEqual([0, TILE_COUNT, 0]);
  });

  it('matches exact tenths of a percent', () => {
    expect(allocateTiles([450n, 535n, 15n], 1000)).toEqual([450, 535, 15]);
  });

  it('hands leftover tiles to the largest remainders and keeps the total', () => {
    expect(allocateTiles([1n, 1n, 1n], 10)).toEqual([4, 3, 3]);
    expect(allocateTiles([2n, 1n], 10)).toEqual([7, 3]);
  });

  it('returns no tiles for an empty census', () => {
    expect(allocateTiles([0n, 0n], TILE_COUNT)).toEqual([0, 0]);
  });
});

