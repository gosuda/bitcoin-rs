import type { CensusReport } from '../types/census';
import { formatRatioPercent } from './format';

function formatBtcPlain(sats: bigint): string {
  const sign = sats < 0n ? '-' : '';
  const abs = sats < 0n ? -sats : sats;
  const whole = abs / 100_000_000n;
  const frac = (abs % 100_000_000n).toString().padStart(8, '0');
  return `${sign}${whole}.${frac}`;
}

function csvCell(value: string | number | boolean | bigint): string {
  let text = String(value);
  if (/^[=+\-@\t\r]/.test(text)) {
    text = `'${text}`;
  }
  if (/[",\n\r]/.test(text)) {
    return `"${text.replace(/"/g, '""')}"`;
  }
  return text;
}

export function buildBreakdownCsv(report: CensusReport): string {
  const headers = [
    'network',
    'height',
    'block_hash',
    'hash_serialized_3',
    'history_complete',
    'output_type',
    'level',
    'source',
    'p2mr_pre_activation',
    'outputs',
    'outputs_share',
    'sats',
    'btc',
    'sats_share',
  ];
  const lines = [headers.join(',')];

  for (const row of report.rows) {
    lines.push(
      [
        report.network,
        report.height,
        report.block_hash,
        report.hash_serialized_3,
        report.history_complete,
        row.output_type,
        row.level,
        row.source,
        row.p2mr_pre_activation,
        row.outputs,
        formatRatioPercent(row.outputs, report.total.outputs),
        row.sats,
        formatBtcPlain(row.sats),
        formatRatioPercent(row.sats, report.total.sats),
      ]
        .map(csvCell)
        .join(','),
    );
  }

  lines.push(
    [
      report.network,
      report.height,
      report.block_hash,
      report.hash_serialized_3,
      report.history_complete,
      'TOTAL',
      'ALL',
      'ALL',
      'ALL',
      report.total.outputs,
      formatRatioPercent(report.total.outputs, report.total.outputs),
      report.total.sats,
      formatBtcPlain(report.total.sats),
      formatRatioPercent(report.total.sats, report.total.sats),
    ]
      .map(csvCell)
      .join(','),
  );

  return lines.join('\n') + '\n';
}

export function triggerDownload(
  filename: string,
  content: string,
  mimeType: string,
): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  window.setTimeout(() => URL.revokeObjectURL(url), 0);
}

export function triggerDataUrlDownload(filename: string, dataUrl: string): void {
  const link = document.createElement('a');
  link.href = dataUrl;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
}
