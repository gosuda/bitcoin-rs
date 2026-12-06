import { parseCensusJsonText } from '../lib/contract';
import type { DatasetDescriptor } from '../types/census';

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
