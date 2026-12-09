import { describe, expect, it } from 'vitest';
import {
  CensusContractError,
  parseCensusJsonText,
  parseCensusReport,
} from '../lib/contract';
import { formatBtcExact, formatRatioPercent } from '../lib/format';
import { SYNTHETIC_LEGACY_SCHEMA_SAMPLE } from './fixtures/sampleSchemaDemo';

function contractIssuesForInvalidReport(invalidReport: unknown) {
  try {
    parseCensusReport(invalidReport);
  } catch (error) {
    if (error instanceof CensusContractError) {
      return error.issues;
    }
    throw error;
  }
  throw new Error(
    'Expected parseCensusReport to throw CensusContractError, but it succeeded',
  );
}

function makeValidReport(overrides: Record<string, unknown> = {}) {
  return {
    schema_version: 'bip362-census.v1',
    network: 'regtest',
    height: 200,
    block_hash: '385901ccbd69dff6bbd00065d01fb8a9e464dede7cfe0372443884f9b1dcf6b9',
    hash_serialized_3:
      '17dcc016d188d16068907cdeb38b75691a118d43053b8cd6a25969419381d13a',
    draft_revision: 'e6550b9fc0383959ad75ec54017d8ceda4a41b08',
    reference_vectors_revision: '9e27fc7fecc0cd3fa0240a256e83901297d18f7a',
    history: 'active-chain block export from genesis',
    history_complete: true,
    utxo_basis: 'replay cross-checked against supplied snapshot',
    snapshot: {
      format: 'core-v2',
      hash_serialized_3:
        '17dcc016d188d16068907cdeb38b75691a118d43053b8cd6a25969419381d13a',
      total: { outputs: 200, sats: 872_500_000_000 },
    },
    total: { outputs: 200, sats: 872_500_000_000 },
    by_level: {
      EXPOSED_AT_REST: { outputs: 0, sats: 0 },
      EXPOSED_ON_SPEND: { outputs: 200, sats: 872_500_000_000 },
      NOT_EXPOSED: { outputs: 0, sats: 0 },
      UNDETERMINED: { outputs: 0, sats: 0 },
    },
    rows: [
      {
        output_type: 'p2wsh',
        level: 'EXPOSED_ON_SPEND',
        source: 'none',
        p2mr_pre_activation: false,
        outputs: 200,
        sats: 872_500_000_000,
      },
    ],
    ...overrides,
  };
}

describe('census contract boundary', () => {
  it('accepts versioned bip362-census.v1 reports with exact BigInt accounting', () => {
    const report = parseCensusReport(makeValidReport());
    expect(report.schema_version).toBe('bip362-census.v1');
    expect(report.compatibility_mode).toBe('versioned');
    expect(report.total.outputs).toBe(200n);
    expect(report.total.sats).toBe(872_500_000_000n);
    expect(formatBtcExact(report.total.sats)).toBe('8,725.00000000 BTC');
    expect(formatRatioPercent(1n, 200n)).toBe('0.50%');
  });

  it('normalizes legacy unversioned reports via explicit compatibility path', () => {
    const report = parseCensusReport(SYNTHETIC_LEGACY_SCHEMA_SAMPLE);
    expect(report.schema_version).toBe('bip362-census.v1');
    expect(report.compatibility_mode).toBe('unversioned_compat');
    expect(report.legacy?.exposed.outputs).toBe(340n);
  });

  it('rejects unsupported schema_version explicitly', () => {
    expect(() =>
      parseCensusReport(makeValidReport({ schema_version: 'bip362-census.v99' })),
    ).toThrow(CensusContractError);
  });

  it('rejects malformed JSON and unreconciled totals', () => {
    expect(() => parseCensusJsonText('{broken json')).toThrow(CensusContractError);
    expect(() =>
      parseCensusReport(
        makeValidReport({
          total: { outputs: 201, sats: 872_500_000_000 },
        }),
      ),
    ).toThrow(CensusContractError);
  });

  it('rejects snapshot commitment mismatches and negative satoshis', () => {
    expect(() =>
      parseCensusReport(
        makeValidReport({
          snapshot: {
            format: 'core-v2',
            hash_serialized_3: '0'.repeat(64),
            total: { outputs: 200, sats: 872_500_000_000 },
          },
        }),
      ),
    ).toThrow(CensusContractError);

    const issues = contractIssuesForInvalidReport(
      makeValidReport({
        rows: [
          {
            output_type: 'p2wsh',
            level: 'EXPOSED_ON_SPEND',
            source: 'none',
            p2mr_pre_activation: false,
            outputs: 200,
            sats: -1,
          },
        ],
      }),
    );
    expect(
      issues.some((issue) => {
        const text =
          typeof issue === 'string' ? issue : JSON.stringify(issue);
        return text.includes('rows[0].sats') && text.includes('non-negative');
      }),
    ).toBe(true);
  });

  it('reports snapshot.format for an empty snapshot format while accepting valid reports', () => {
    const issues = contractIssuesForInvalidReport(
      makeValidReport({
        snapshot: {
          format: '',
          hash_serialized_3:
            '17dcc016d188d16068907cdeb38b75691a118d43053b8cd6a25969419381d13a',
          total: { outputs: 200, sats: 872_500_000_000 },
        },
      }),
    );
    expect(
      issues.some((issue) => {
        const text =
          typeof issue === 'string' ? issue : JSON.stringify(issue);
        return text.includes('snapshot.format');
      }),
    ).toBe(true);
    expect(parseCensusReport(makeValidReport()).schema_version).toBe(
      'bip362-census.v1',
    );
  });

  it('rejects inconsistent legacy category sums', () => {
    const badLegacy = structuredClone(
      SYNTHETIC_LEGACY_SCHEMA_SAMPLE,
    ) as unknown as Record<string, unknown>;
    (badLegacy.legacy as Record<string, unknown>).exposed = {
      outputs: 999,
      sats: 44_500_000_000,
    };
    expect(() => parseCensusReport(badLegacy)).toThrow(CensusContractError);
  });
});
