export const SUPPORTED_SCHEMA_VERSION = 'bip362-census.v1' as const;

export const EXPOSURE_LEVELS = [
  'EXPOSED_AT_REST',
  'EXPOSED_ON_SPEND',
  'NOT_EXPOSED',
  'UNDETERMINED',
] as const;

export type ExposureLevel = (typeof EXPOSURE_LEVELS)[number];

export const CANONICAL_SCRIPT_TYPES = [
  'p2pk',
  'bare_multisig',
  'p2pkh',
  'p2wpkh',
  'p2sh',
  'p2wsh',
  'p2tr',
  'p2mr',
  'other',
] as const;

export type CanonicalScriptType = (typeof CANONICAL_SCRIPT_TYPES)[number];
export type ScriptType = CanonicalScriptType | (string & {});

export const DISCLOSURE_SOURCES = ['direct', 'historical', 'none'] as const;
export type DisclosureSource = (typeof DISCLOSURE_SOURCES)[number];

export interface Totals {
  outputs: bigint;
  sats: bigint;
}

export interface CensusRow {
  output_type: ScriptType;
  level: ExposureLevel;
  source: DisclosureSource;
  p2mr_pre_activation: boolean;
  outputs: bigint;
  sats: bigint;
}

export interface SnapshotSummary {
  format: 'native-v4' | 'core-v2' | (string & {});
  hash_serialized_3: string;
  total: Totals;
}

export interface LegacyCounts {
  total: Totals;
  exposed: Totals;
}

export interface LegacyComparison {
  rules_revision: string;
  evidence: string;
  exposed: Totals;
  exposed_output_delta_from_published: bigint;
  exposed_sat_delta_from_published: bigint;
  by_output_type: Record<string, LegacyCounts>;
}

export type CompatibilityMode = 'versioned' | 'unversioned_compat';

export interface CensusReport {
  schema_version: string;
  compatibility_mode: CompatibilityMode;
  network: string;
  height: number;
  block_hash: string;
  hash_serialized_3: string;
  draft_revision: string;
  reference_vectors_revision: string;
  history: string;
  history_complete: boolean;
  utxo_basis: string;
  snapshot?: SnapshotSummary;
  total: Totals;
  by_level: Record<ExposureLevel, Totals>;
  rows: CensusRow[];
  published_utxo_total?: Totals;
  legacy?: LegacyComparison;
}

export type DatasetProvenanceKind =
  | 'fixture'
  | 'sample'
  | 'independent_mainnet'
  | 'user_upload';

export interface DatasetDescriptor {
  id: string;
  label: string;
  shortLabel: string;
  provenanceKind: DatasetProvenanceKind;
  provenanceBadge: string;
  description: string;
  reproduceCommand: string;
  report: CensusReport;
  rawJson: unknown;
}

export interface NodeLiveStatus {
  network: string;
  blocks: number;
  headers: number;
  bestblockhash: string;
  verificationprogress: number;
  initialblockdownload: boolean;
  pruned: boolean;
  size_on_disk: number;
  mediantime?: number;
  fetched_at: string;
}

export type MetricMode = 'sats' | 'outputs';
