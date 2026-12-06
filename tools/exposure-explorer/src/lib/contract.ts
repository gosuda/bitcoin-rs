import {
  DISCLOSURE_SOURCES,
  EXPOSURE_LEVELS,
  SUPPORTED_SCHEMA_VERSION,
  type CensusReport,
  type CensusRow,
  type CompatibilityMode,
  type DisclosureSource,
  type ExposureLevel,
  type LegacyComparison,
  type LegacyCounts,
  type SnapshotSummary,
  type Totals,
} from '../types/census';

export class CensusContractError extends Error {
  public readonly issues: string[];

  constructor(message: string, issues: string[] = [message]) {
    super(message);
    this.name = 'CensusContractError';
    this.issues = issues;
  }
}

const HEX64_RE = /^[0-9a-f]{64}$/;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function expectString(
  obj: Record<string, unknown>,
  field: string,
  issues: string[],
  pattern?: RegExp,
): string {
  const raw = obj[field];
  if (typeof raw !== 'string' || raw.trim().length === 0) {
    issues.push(`Field "${field}" must be a non-empty string.`);
    return '';
  }
  if (pattern && !pattern.test(raw)) {
    issues.push(`Field "${field}" failed format check (${pattern.source}).`);
  }
  return raw;
}

function expectNonNegSafeBigInt(
  raw: unknown,
  path: string,
  issues: string[],
): bigint {
  if (typeof raw === 'number') {
    if (!Number.isSafeInteger(raw) || raw < 0) {
      issues.push(
        `Field "${path}" must be a non-negative safe integer (received ${String(raw)}).`,
      );
      return 0n;
    }
    return BigInt(raw);
  }
  if (typeof raw === 'string' && /^(0|[1-9][0-9]*)$/.test(raw)) {
    return BigInt(raw);
  }
  issues.push(`Field "${path}" must be a non-negative integer.`);
  return 0n;
}

function expectSignedBigInt(raw: unknown, path: string, issues: string[]): bigint {
  if (typeof raw === 'number') {
    if (!Number.isSafeInteger(raw)) {
      issues.push(
        `Field "${path}" must be a safe integer (received ${String(raw)}).`,
      );
      return 0n;
    }
    return BigInt(raw);
  }
  if (typeof raw === 'string' && /^-?(0|[1-9][0-9]*)$/.test(raw)) {
    return BigInt(raw);
  }
  issues.push(`Field "${path}" must be a signed integer.`);
  return 0n;
}

function parseTotals(raw: unknown, path: string, issues: string[]): Totals {
  if (!isRecord(raw)) {
    issues.push(`Object "${path}" is required.`);
    return { outputs: 0n, sats: 0n };
  }
  return {
    outputs: expectNonNegSafeBigInt(raw.outputs, `${path}.outputs`, issues),
    sats: expectNonNegSafeBigInt(raw.sats, `${path}.sats`, issues),
  };
}

function zeroTotals(): Totals {
  return { outputs: 0n, sats: 0n };
}

function addTotals(acc: Totals, next: Totals): Totals {
  return {
    outputs: acc.outputs + next.outputs,
    sats: acc.sats + next.sats,
  };
}

function parseSnapshot(
  raw: unknown,
  reportCommitment: string,
  reportTotal: Totals,
  issues: string[],
): SnapshotSummary | undefined {
  if (raw === undefined || raw === null) {
    return undefined;
  }
  if (!isRecord(raw)) {
    issues.push('Field "snapshot" must be an object when present.');
    return undefined;
  }
  const format = expectString(raw, 'snapshot.format' in raw ? 'snapshot.format' : 'format', issues);
  const actualFormat =
    typeof raw.format === 'string' && raw.format.length > 0 ? raw.format : format;
  const hash = expectString(raw, 'hash_serialized_3', issues, HEX64_RE);
  const total = parseTotals(raw.total, 'snapshot.total', issues);
  if (hash && reportCommitment && hash !== reportCommitment) {
    issues.push(
      `Snapshot hash_serialized_3 (${hash}) disagrees with report commitment (${reportCommitment}).`,
    );
  }
  if (total.outputs !== reportTotal.outputs || total.sats !== reportTotal.sats) {
    issues.push(
      'Snapshot total outputs/sats disagree with report totals.',
    );
  }
  return {
    format: actualFormat,
    hash_serialized_3: hash,
    total,
  };
}

function parseLegacy(raw: unknown, issues: string[]): LegacyComparison | undefined {
  if (raw === undefined || raw === null) {
    return undefined;
  }
  if (!isRecord(raw)) {
    issues.push('Field "legacy" must be an object when present.');
    return undefined;
  }
  const rules_revision = expectString(raw, 'rules_revision', issues);
  const evidence = expectString(raw, 'evidence', issues);
  const exposed = parseTotals(raw.exposed, 'legacy.exposed', issues);
  const exposed_output_delta_from_published = expectSignedBigInt(
    raw.exposed_output_delta_from_published,
    'legacy.exposed_output_delta_from_published',
    issues,
  );
  const exposed_sat_delta_from_published = expectSignedBigInt(
    raw.exposed_sat_delta_from_published,
    'legacy.exposed_sat_delta_from_published',
    issues,
  );

  if (!isRecord(raw.by_output_type)) {
    issues.push('Field "legacy.by_output_type" must be an object.');
    return undefined;
  }

  const by_output_type: Record<string, LegacyCounts> = {};
  let legacyExposedSum = zeroTotals();
  for (const [scriptType, countsRaw] of Object.entries(raw.by_output_type)) {
    if (!isRecord(countsRaw)) {
      issues.push(`Field "legacy.by_output_type.${scriptType}" must be an object.`);
      continue;
    }
    const total = parseTotals(
      countsRaw.total,
      `legacy.by_output_type.${scriptType}.total`,
      issues,
    );
    const typeExposed = parseTotals(
      countsRaw.exposed,
      `legacy.by_output_type.${scriptType}.exposed`,
      issues,
    );
    if (
      typeExposed.outputs > total.outputs ||
      typeExposed.sats > total.sats
    ) {
      issues.push(
        `Legacy ${scriptType} exposed totals exceed category total.`,
      );
    }
    by_output_type[scriptType] = { total, exposed: typeExposed };
    legacyExposedSum = addTotals(legacyExposedSum, typeExposed);
  }

  if (
    legacyExposedSum.outputs !== exposed.outputs ||
    legacyExposedSum.sats !== exposed.sats
  ) {
    issues.push(
      'Legacy by_output_type exposed sums do not reconcile with legacy.exposed.',
    );
  }

  return {
    rules_revision,
    evidence,
    exposed,
    exposed_output_delta_from_published,
    exposed_sat_delta_from_published,
    by_output_type,
  };
}

export function parseCensusReport(input: unknown): CensusReport {
  if (!isRecord(input)) {
    throw new CensusContractError('Report payload must be a JSON object.');
  }

  const issues: string[] = [];

  let schemaVersion: string = SUPPORTED_SCHEMA_VERSION;
  let compatibilityMode: CompatibilityMode = 'versioned';

  if (input.schema_version === undefined) {
    compatibilityMode = 'unversioned_compat';
  } else if (input.schema_version === SUPPORTED_SCHEMA_VERSION) {
    schemaVersion = SUPPORTED_SCHEMA_VERSION;
    compatibilityMode = 'versioned';
  } else {
    throw new CensusContractError(
      `Unsupported census schema_version "${String(input.schema_version)}"; expected "${SUPPORTED_SCHEMA_VERSION}".`,
    );
  }

  const network = expectString(input, 'network', issues);
  const heightRaw = input.height;
  let height = 0;
  if (
    typeof heightRaw !== 'number' ||
    !Number.isSafeInteger(heightRaw) ||
    heightRaw < 0
  ) {
    issues.push('Field "height" must be a non-negative integer.');
  } else {
    height = heightRaw;
  }

  const block_hash = expectString(input, 'block_hash', issues, HEX64_RE);
  const hash_serialized_3 = expectString(
    input,
    'hash_serialized_3',
    issues,
    HEX64_RE,
  );
  const draft_revision = expectString(input, 'draft_revision', issues);
  const reference_vectors_revision = expectString(
    input,
    'reference_vectors_revision',
    issues,
  );
  const history = expectString(input, 'history', issues);
  const utxo_basis = expectString(input, 'utxo_basis', issues);

  if (typeof input.history_complete !== 'boolean') {
    issues.push('Field "history_complete" must be a boolean.');
  }
  const history_complete = Boolean(input.history_complete);

  const total = parseTotals(input.total, 'total', issues);

  if (!isRecord(input.by_level)) {
    issues.push('Field "by_level" must be an object keyed by BIP 362 level.');
  }
  const byLevelInput = isRecord(input.by_level) ? input.by_level : {};
  const by_level = {} as Record<ExposureLevel, Totals>;
  let levelSum = zeroTotals();
  for (const level of EXPOSURE_LEVELS) {
    const entry = parseTotals(
      byLevelInput[level],
      `by_level.${level}`,
      issues,
    );
    by_level[level] = entry;
    levelSum = addTotals(levelSum, entry);
  }

  for (const key of Object.keys(byLevelInput)) {
    if (!EXPOSURE_LEVELS.includes(key as ExposureLevel)) {
      issues.push(`Unknown level "${key}" in by_level.`);
    }
  }

  if (levelSum.outputs !== total.outputs || levelSum.sats !== total.sats) {
    issues.push(
      `by_level sums (${levelSum.outputs} outputs / ${levelSum.sats} sats) do not match report total (${total.outputs} outputs / ${total.sats} sats).`,
    );
  }

  if (!Array.isArray(input.rows)) {
    issues.push('Field "rows" must be an array.');
  }
  const rowsInput = Array.isArray(input.rows) ? input.rows : [];
  const rows: CensusRow[] = [];
  const rowSumByLevel: Record<ExposureLevel, Totals> = {
    EXPOSED_AT_REST: zeroTotals(),
    EXPOSED_ON_SPEND: zeroTotals(),
    NOT_EXPOSED: zeroTotals(),
    UNDETERMINED: zeroTotals(),
  };
  let rowSum = zeroTotals();

  rowsInput.forEach((rawRow, idx) => {
    const prefix = `rows[${idx}]`;
    if (!isRecord(rawRow)) {
      issues.push(`${prefix} must be an object.`);
      return;
    }
    const output_type = expectString(rawRow, 'output_type', issues);
    const levelRaw = expectString(rawRow, 'level', issues);
    if (!EXPOSURE_LEVELS.includes(levelRaw as ExposureLevel)) {
      issues.push(`${prefix}.level "${levelRaw}" is invalid.`);
      return;
    }
    const level = levelRaw as ExposureLevel;
    const sourceRaw = expectString(rawRow, 'source', issues);
    if (!DISCLOSURE_SOURCES.includes(sourceRaw as DisclosureSource)) {
      issues.push(`${prefix}.source "${sourceRaw}" is invalid.`);
      return;
    }
    const source = sourceRaw as DisclosureSource;
    if (typeof rawRow.p2mr_pre_activation !== 'boolean') {
      issues.push(`${prefix}.p2mr_pre_activation must be a boolean.`);
    }
    const outputs = expectNonNegSafeBigInt(
      rawRow.outputs,
      `${prefix}.outputs`,
      issues,
    );
    const sats = expectNonNegSafeBigInt(rawRow.sats, `${prefix}.sats`, issues);

    const row: CensusRow = {
      output_type,
      level,
      source,
      p2mr_pre_activation: Boolean(rawRow.p2mr_pre_activation),
      outputs,
      sats,
    };
    rows.push(row);
    const rowTotals = { outputs, sats };
    rowSum = addTotals(rowSum, rowTotals);
    rowSumByLevel[level] = addTotals(rowSumByLevel[level], rowTotals);
  });

  if (rowSum.outputs !== total.outputs || rowSum.sats !== total.sats) {
    issues.push(
      `Row sums (${rowSum.outputs} outputs / ${rowSum.sats} sats) do not match report total (${total.outputs} outputs / ${total.sats} sats).`,
    );
  }

  for (const level of EXPOSURE_LEVELS) {
    if (
      rowSumByLevel[level].outputs !== by_level[level].outputs ||
      rowSumByLevel[level].sats !== by_level[level].sats
    ) {
      issues.push(
        `Row sum for ${level} does not reconcile with by_level.${level}.`,
      );
    }
  }

  const snapshot = parseSnapshot(
    input.snapshot,
    hash_serialized_3,
    total,
    issues,
  );

  let published_utxo_total: Totals | undefined;
  if (input.published_utxo_total !== undefined && input.published_utxo_total !== null) {
    published_utxo_total = parseTotals(
      input.published_utxo_total,
      'published_utxo_total',
      issues,
    );
  }

  const legacy = parseLegacy(input.legacy, issues);

  if (issues.length > 0) {
    throw new CensusContractError(
      `Invalid exposure-census report (${issues.length} contract violation${issues.length === 1 ? '' : 's'}).`,
      issues,
    );
  }

  return {
    schema_version: schemaVersion,
    compatibility_mode: compatibilityMode,
    network,
    height,
    block_hash,
    hash_serialized_3,
    draft_revision,
    reference_vectors_revision,
    history,
    history_complete,
    utxo_basis,
    snapshot,
    total,
    by_level,
    rows,
    published_utxo_total,
    legacy,
  };
}

export function parseCensusJsonText(text: string): {
  report: CensusReport;
  rawJson: unknown;
} {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (err) {
    throw new CensusContractError(
      `Malformed JSON: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  return {
    report: parseCensusReport(parsed),
    rawJson: parsed,
  };
}
