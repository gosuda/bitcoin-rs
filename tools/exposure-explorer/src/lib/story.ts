import type { CensusReport, CensusRow, Totals } from '../types/census';
import type { FilterState } from './aggregate';
import { formatBtcWhole, formatInteger, formatRatioPercent } from './format';

export const TILE_COUNT = 1000;

export const SEGMENT_IDS = [
  'p2pk',
  'reused',
  'taproot',
  'other_at_rest',
  'on_spend',
  'not_exposed',
  'undetermined',
] as const;

export type SegmentId = (typeof SEGMENT_IDS)[number];

export interface ExposureSegment {
  id: SegmentId;
  label: string;
  body: string;
  color: string;
  atRest: boolean;
  total: Totals;
  filter: FilterState;
}

const SEGMENT_META: Record<
  SegmentId,
  { label: string; body: string; color: string; atRest: boolean; filter: FilterState }
> = {
  p2pk: {
    label: 'Early P2PK coins',
    body: 'The first bitcoin outputs paid straight to a public key, with no hash in front of it. Satoshi-era block rewards still sit in this format.',
    color: '#c20f2c',
    atRest: true,
    filter: { level: 'EXPOSED_AT_REST', scriptType: 'p2pk', source: 'ALL' },
  },
  reused: {
    label: 'Reused addresses',
    body: 'Spending from an address publishes its key for good. Whatever is still held there, and whatever arrives later, sits behind a known key.',
    color: '#ec3d54',
    atRest: true,
    filter: { level: 'EXPOSED_AT_REST', scriptType: 'ALL', source: 'historical' },
  },
  taproot: {
    label: 'Taproot',
    body: 'Taproot outputs carry their key in the open by design. The newest format has the same exposure as the oldest.',
    color: '#f78a98',
    atRest: true,
    filter: { level: 'EXPOSED_AT_REST', scriptType: 'p2tr', source: 'ALL' },
  },
  other_at_rest: {
    label: 'Other exposed scripts',
    body: 'Bare multisig and other scripts that write their public keys directly into the output.',
    color: '#fbc0c7',
    atRest: true,
    filter: { level: 'EXPOSED_AT_REST', scriptType: 'ALL', source: 'direct' },
  },
  on_spend: {
    label: 'Hidden until spent',
    body: 'These keys are still behind a hash. They become public the moment the owner broadcasts a spend.',
    color: '#e9e5e0',
    atRest: false,
    filter: { level: 'EXPOSED_ON_SPEND', scriptType: 'ALL', source: 'ALL' },
  },
  not_exposed: {
    label: 'Not exposed',
    body: 'Outputs whose security does not depend on a secp256k1 public key staying hidden.',
    color: '#a9d3c5',
    atRest: false,
    filter: { level: 'NOT_EXPOSED', scriptType: 'ALL', source: 'ALL' },
  },
  undetermined: {
    label: 'Undetermined',
    body: 'Outputs the census could not classify, from missing spend history or an unrecognized key structure.',
    color: '#c3c7d0',
    atRest: false,
    filter: { level: 'UNDETERMINED', scriptType: 'ALL', source: 'ALL' },
  },
};

export function segmentOfRow(row: CensusRow): SegmentId {
  switch (row.level) {
    case 'EXPOSED_ON_SPEND':
      return 'on_spend';
    case 'NOT_EXPOSED':
      return 'not_exposed';
    case 'UNDETERMINED':
      return 'undetermined';
    case 'EXPOSED_AT_REST':
      break;
  }
  if (row.output_type === 'p2pk') {
    return 'p2pk';
  }
  if (row.source === 'historical') {
    return 'reused';
  }
  if (row.output_type === 'p2tr') {
    return 'taproot';
  }
  return 'other_at_rest';
}

export function buildExposureSegments(rows: readonly CensusRow[]): ExposureSegment[] {
  const totals = new Map<SegmentId, Totals>(
    SEGMENT_IDS.map((id) => [id, { outputs: 0n, sats: 0n }]),
  );
  for (const row of rows) {
    const entry = totals.get(segmentOfRow(row))!;
    entry.outputs += row.outputs;
    entry.sats += row.sats;
  }
  return SEGMENT_IDS.map((id) => ({ id, ...SEGMENT_META[id], total: totals.get(id)! }));
}

export function allocateTiles(weights: readonly bigint[], tileCount: number): number[] {
  const total = weights.reduce((acc, weight) => acc + weight, 0n);
  if (total <= 0n) {
    return weights.map(() => 0);
  }
  const tiles = BigInt(tileCount);
  const base = weights.map((weight) => Number((weight * tiles) / total));
  const remainders = weights.map((weight, index) => ({
    index,
    remainder: (weight * tiles) % total,
  }));
  let unassigned = tileCount - base.reduce((acc, count) => acc + count, 0);
  remainders.sort((a, b) =>
    a.remainder === b.remainder ? a.index - b.index : a.remainder > b.remainder ? -1 : 1,
  );
  for (const { index } of remainders) {
    if (unassigned === 0) {
      break;
    }
    base[index] += 1;
    unassigned -= 1;
  }
  return base;
}

export interface TiledSegment {
  segment: ExposureSegment;
  tiles: number;
}

export function tileSegments(segments: readonly ExposureSegment[]): TiledSegment[] {
  const counts = allocateTiles(
    segments.map((segment) => segment.total.sats),
    TILE_COUNT,
  );
  return segments
    .map((segment, index) => ({ segment, tiles: counts[index] }))
    .filter((entry) => entry.tiles > 0);
}

export function buildShareText(report: CensusReport): string {
  const atRest = report.by_level.EXPOSED_AT_REST;
  return [
    `${formatBtcWhole(atRest.sats)} BTC sits behind public keys anyone can already read on-chain.`,
    `That is ${formatRatioPercent(atRest.sats, report.total.sats)} of all bitcoin, counted at block ${formatInteger(BigInt(report.height))} with bitcoin-rs.`,
  ].join('\n');
}

