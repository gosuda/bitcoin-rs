import {
  CANONICAL_SCRIPT_TYPES,
  EXPOSURE_LEVELS,
  type CensusRow,
  type DisclosureSource,
  type ExposureLevel,
  type MetricMode,
  type ScriptType,
  type Totals,
} from '../types/census';
import { LEVEL_LABELS, SOURCE_LABELS, formatScriptType } from './format';
import { SEGMENT_IDS, type SegmentId } from './story';

export interface FilterState {
  level: ExposureLevel | 'ALL';
  scriptType: ScriptType | 'ALL';
  source: DisclosureSource | 'ALL';
}

export interface ScriptTypeAggregate {
  scriptType: ScriptType;
  label: string;
  total: Totals;
  byLevel: Record<ExposureLevel, Totals>;
  bySource: Record<DisclosureSource, Totals>;
  directExposedAtRest: Totals;
  historicalExposedAtRest: Totals;
}

export interface TreemapLeaf {
  name: string;
  scriptType: ScriptType;
  level: ExposureLevel;
  source: DisclosureSource;
  p2mrPreActivation: boolean;
  outputs: bigint;
  sats: bigint;
  value: number;
}

export interface TreemapBranch {
  name: string;
  scriptType: ScriptType;
  outputs: bigint;
  sats: bigint;
  value: number;
  children: TreemapLeaf[];
}

export function filterRows(
  rows: readonly CensusRow[],
  filter: FilterState,
): CensusRow[] {
  return rows.filter((row) => {
    if (filter.level !== 'ALL' && row.level !== filter.level) {
      return false;
    }
    if (filter.scriptType !== 'ALL' && row.output_type !== filter.scriptType) {
      return false;
    }
    if (filter.source !== 'ALL' && row.source !== filter.source) {
      return false;
    }
    return true;
  });
}

export function sumRows(rows: readonly CensusRow[]): Totals {
  return rows.reduce<Totals>(
    (acc, row) => ({
      outputs: acc.outputs + row.outputs,
      sats: acc.sats + row.sats,
    }),
    { outputs: 0n, sats: 0n },
  );
}

export function presentScriptTypes(
  rows: readonly CensusRow[],
  includeZeroCanonical: boolean,
): ScriptType[] {
  const present = new Set<ScriptType>(rows.map((r) => r.output_type));
  const ordered: ScriptType[] = [];

  for (const canonical of CANONICAL_SCRIPT_TYPES) {
    if (includeZeroCanonical || present.has(canonical)) {
      ordered.push(canonical);
      present.delete(canonical);
    }
  }
  for (const extra of Array.from(present).sort()) {
    ordered.push(extra);
  }
  return ordered;
}

export function aggregateByScriptType(
  rows: readonly CensusRow[],
  includeZeroCanonical = false,
): ScriptTypeAggregate[] {
  const types = presentScriptTypes(rows, includeZeroCanonical);
  const map = new Map<ScriptType, ScriptTypeAggregate>();

  for (const scriptType of types) {
    map.set(scriptType, {
      scriptType,
      label: formatScriptType(scriptType),
      total: { outputs: 0n, sats: 0n },
      byLevel: {
        EXPOSED_AT_REST: { outputs: 0n, sats: 0n },
        EXPOSED_ON_SPEND: { outputs: 0n, sats: 0n },
        NOT_EXPOSED: { outputs: 0n, sats: 0n },
        UNDETERMINED: { outputs: 0n, sats: 0n },
      },
      bySource: {
        direct: { outputs: 0n, sats: 0n },
        historical: { outputs: 0n, sats: 0n },
        none: { outputs: 0n, sats: 0n },
      },
      directExposedAtRest: { outputs: 0n, sats: 0n },
      historicalExposedAtRest: { outputs: 0n, sats: 0n },
    });
  }

  for (const row of rows) {
    const agg = map.get(row.output_type);
    if (!agg) {
      continue;
    }
    agg.total.outputs += row.outputs;
    agg.total.sats += row.sats;
    agg.byLevel[row.level].outputs += row.outputs;
    agg.byLevel[row.level].sats += row.sats;
    agg.bySource[row.source].outputs += row.outputs;
    agg.bySource[row.source].sats += row.sats;
    if (row.level === 'EXPOSED_AT_REST' && row.source === 'direct') {
      agg.directExposedAtRest.outputs += row.outputs;
      agg.directExposedAtRest.sats += row.sats;
    } else if (row.level === 'EXPOSED_AT_REST' && row.source === 'historical') {
      agg.historicalExposedAtRest.outputs += row.outputs;
      agg.historicalExposedAtRest.sats += row.sats;
    }
  }

  return Array.from(map.values());
}

export function buildTreemapData(
  rows: readonly CensusRow[],
  metric: MetricMode,
): TreemapBranch[] {
  const branches = new Map<ScriptType, TreemapBranch>();

  for (const row of rows) {
    let branch = branches.get(row.output_type);
    if (!branch) {
      branch = {
        name: formatScriptType(row.output_type),
        scriptType: row.output_type,
        outputs: 0n,
        sats: 0n,
        value: 0,
        children: [],
      };
      branches.set(row.output_type, branch);
    }
    branch.outputs += row.outputs;
    branch.sats += row.sats;
    const numericWeight =
      metric === 'sats' ? Number(row.sats) : Number(row.outputs);
    if (numericWeight <= 0) {
      continue;
    }
    branch.value += numericWeight;
    branch.children.push({
      name: `${formatScriptType(row.output_type)} · ${LEVEL_LABELS[row.level]} (${SOURCE_LABELS[row.source]})`,
      scriptType: row.output_type,
      level: row.level,
      source: row.source,
      p2mrPreActivation: row.p2mr_pre_activation,
      outputs: row.outputs,
      sats: row.sats,
      value: numericWeight,
    });
  }

  return Array.from(branches.values())
    .filter((branch) => branch.value > 0)
    .sort((a, b) => b.value - a.value);
}

export function extractShareableSearchParams(
  datasetId: string,
  metric: MetricMode,
  filter: FilterState,
  segmentId: SegmentId | null = null,
): string {
  const params = new URLSearchParams();
  params.set('dataset', datasetId);
  params.set('metric', metric);
  if (filter.level !== 'ALL') {
    params.set('level', filter.level);
  }
  if (filter.scriptType !== 'ALL') {
    params.set('type', filter.scriptType);
  }
  if (filter.source !== 'ALL') {
    params.set('source', filter.source);
  }
  if (segmentId) {
    params.set('segment', segmentId);
  }
  return params.toString();
}

export function parseInitialViewState(search: string): {
  datasetId?: string;
  metric: MetricMode;
  filter: FilterState;
  segmentId?: SegmentId;
} {
  const params = new URLSearchParams(search);
  const metric = params.get('metric') === 'outputs' ? 'outputs' : 'sats';
  const rawSegment = params.get('segment');
  const segmentId =
    rawSegment && (SEGMENT_IDS as readonly string[]).includes(rawSegment)
      ? (rawSegment as SegmentId)
      : undefined;
  if (segmentId) {
    return {
      datasetId: params.get('dataset') ?? undefined,
      metric,
      filter: { level: 'ALL', scriptType: 'ALL', source: 'ALL' },
      segmentId,
    };
  }
  const rawLevel = params.get('level');
  const level =
    rawLevel && EXPOSURE_LEVELS.includes(rawLevel as ExposureLevel)
      ? (rawLevel as ExposureLevel)
      : 'ALL';
  const scriptType = params.get('type')?.trim() || 'ALL';
  const rawSource = params.get('source');
  const source =
    rawSource === 'direct' || rawSource === 'historical' || rawSource === 'none'
      ? rawSource
      : 'ALL';
  return {
    datasetId: params.get('dataset') ?? undefined,
    metric,
    filter: { level, scriptType, source },
  };
}
