import { parseCensusJsonText } from '../lib/contract';
import type { DatasetDescriptor } from '../types/census';

export function parseOptionalLiveMainnet(text: string): DatasetDescriptor | null {
  const { report, rawJson } = parseCensusJsonText(text);
  if (report.network !== 'mainnet') {
    return null;
  }
  const modeLabel = report.history_complete
    ? 'Full Archival History'
    : 'Snapshot-Only (Partial History)';
  const reproduceCommand = report.history_complete
    ? `exposure-census --network ${report.network} --height ${report.height} --block-hash ${report.block_hash} --blocks <block-export.hex>`
    : `exposure-census --network ${report.network} --height ${report.height} --block-hash ${report.block_hash} --snapshot <snapshot-file> --snapshot-format ${report.snapshot?.format ?? 'native-v4'} --utxo-hash ${report.hash_serialized_3}`;
  return {
    id: `live-${report.network}-${report.height}`,
    label: `Mainnet ${report.height.toLocaleString('en-US')} (${modeLabel})`,
    shortLabel: `Mainnet ${report.height.toLocaleString('en-US')}`,
    provenanceKind: 'independent_mainnet',
    provenanceBadge: report.history_complete
      ? 'INDEPENDENT MAINNET ARCHIVAL'
      : 'INDEPENDENT MAINNET SNAPSHOT',
    description: `Verified Rust exposure-census output for ${report.network} height ${report.height.toLocaleString('en-US')} (${report.utxo_basis}).`,
    reproduceCommand,
    report,
    rawJson,
  };
}
