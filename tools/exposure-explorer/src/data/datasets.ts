import { parseCensusJsonText, parseCensusReport } from '../lib/contract';
import type { DatasetDescriptor } from '../types/census';
import regtest200FullRaw from './regtest-200-full.json';
import regtest200SnapshotRaw from './regtest-200-snapshot.json';
import regtest102P2pkRaw from './regtest-102-p2pk.json';
import { SYNTHETIC_LEGACY_SCHEMA_SAMPLE } from './sampleSchemaDemo';

export const BUILTIN_DATASETS: DatasetDescriptor[] = [
  {
    id: 'regtest-200-full',
    label: 'Core Regtest 200 (Complete Active-Chain History)',
    shortLabel: 'Regtest 200 · Full',
    provenanceKind: 'fixture',
    provenanceBadge: 'RUST REGTEST FIXTURE',
    description:
      'Deterministic exposure-census output replaying genesis through block 200 with Core v2 snapshot verification.',
    reproduceCommand:
      'python3 tools/exposure-census/measure-regtest.py > census-regtest200-full.json',
    report: parseCensusReport(regtest200FullRaw),
    rawJson: regtest200FullRaw,
  },
  {
    id: 'regtest-200-snapshot',
    label: 'Core Regtest 200 (Snapshot-Only Evidence)',
    shortLabel: 'Regtest 200 · Snapshot',
    provenanceKind: 'fixture',
    provenanceBadge: 'RUST REGTEST FIXTURE',
    description:
      'Same Core v2 UTXO state classified without block history, leaving hash-committed P2WSH outputs UNDETERMINED.',
    reproduceCommand:
      'target/debug/exposure-census --network regtest --height 200 --block-hash 385901ccbd69dff6bbd00065d01fb8a9e464dede7cfe0372443884f9b1dcf6b9 --snapshot testdata/storage/fixtures/core-v2/core200.dat --snapshot-format core-v2',
    report: parseCensusReport(regtest200SnapshotRaw),
    rawJson: regtest200SnapshotRaw,
  },
  {
    id: 'regtest-102-p2pk',
    label: 'Regtest 102 Mixed Scripts (Direct + Historical)',
    shortLabel: 'Regtest 102 · Mixed',
    provenanceKind: 'fixture',
    provenanceBadge: 'RUST REGTEST FIXTURE',
    description:
      'Reproducible regtest chain containing P2PK, P2PKH, P2WPKH, and nonstandard outputs with direct and historical disclosures.',
    reproduceCommand:
      'target/debug/exposure-census --network regtest --height 102 --block-hash a664ce7bb0891215bd89e99ac227001fb4c27c534420aeb9f3739e5c8324198a --blocks tools/p2pk-scan/examples/regtest-p2pk.blocks.hex',
    report: parseCensusReport(regtest102P2pkRaw),
    rawJson: regtest102P2pkRaw,
  },
  {
    id: 'sample-legacy-schema-demo',
    label: 'Synthetic Multi-Type & Legacy Schema Sample (Not Mainnet)',
    shortLabel: 'Sample · Schema Demo',
    provenanceKind: 'sample',
    provenanceBadge: 'SAMPLE FIXTURE — NOT MAINNET DATA',
    description:
      'Synthetic non-mainnet fixture demonstrating unversioned schema compatibility, all script types, P2MR pre-activation flag, and legacy comparison.',
    reproduceCommand:
      '# Synthetic sample — generate real mainnet comparison via:\ntarget/debug/exposure-census --network mainnet --height 975019 --block-hash 0000000000000000000158c9898f947463d71d98c97f1dad1639e25114a1dae6 --blocks /archive/mainnet-through-975019.hex --legacy-tables /research/btc-exposure-index/tables',
    report: parseCensusReport(SYNTHETIC_LEGACY_SCHEMA_SAMPLE),
    rawJson: SYNTHETIC_LEGACY_SCHEMA_SAMPLE,
  },
];

export function parseOptionalLiveMainnet(text: string): DatasetDescriptor | null {
  try {
    const { report, rawJson } = parseCensusJsonText(text);
    if (report.network !== 'mainnet') {
      return null;
    }
    const modeLabel = report.history_complete
      ? 'Full Archival History'
      : 'Snapshot-Only (Partial History)';
    return {
      id: `live-${report.network}-${report.height}`,
      label: `Mainnet ${report.height.toLocaleString('en-US')} (${modeLabel})`,
      shortLabel: `Mainnet ${report.height.toLocaleString('en-US')}`,
      provenanceKind: 'independent_mainnet',
      provenanceBadge: report.history_complete
        ? 'INDEPENDENT MAINNET ARCHIVAL'
        : 'INDEPENDENT MAINNET SNAPSHOT',
      description: `Verified Rust exposure-census output for ${report.network} height ${report.height.toLocaleString('en-US')} (${report.utxo_basis}).`,
      reproduceCommand: `exposure-census --network ${report.network} --height ${report.height} --block-hash ${report.block_hash}`,
      report,
      rawJson,
    };
  } catch {
    return null;
  }
}
