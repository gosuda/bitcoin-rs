import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('echarts', async (importOriginal) => {
  const actual = await importOriginal<typeof import('echarts')>();
  return {
    format: actual.format,
    init: vi.fn(() => ({
      setOption: vi.fn(),
      resize: vi.fn(),
      dispose: vi.fn(),
      on: vi.fn(),
      off: vi.fn(),
      getDataURL: vi.fn(() => 'data:image/png;base64,ZmFrZQ=='),
    })),
  };
});

import * as echarts from 'echarts';
import App from '../App';
import regtestReport from './fixtures/regtest-200-full.json';

const mainnetReport = { ...regtestReport, network: 'mainnet' };

function upload(payload: unknown) {
  const file = new File([], 'report.json', { type: 'application/json' });
  Object.defineProperty(file, 'text', { value: async () => JSON.stringify(payload) });
  fireEvent.change(screen.getByLabelText('Load exposure-census JSON file'), {
    target: { files: [file] },
  });
}

async function renderReport() {
  render(<App />);
  await screen.findByRole('heading', { name: 'Bitcoin Exposure Map' });
}

describe('Bitcoin Exposure Map UI', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.history.replaceState(null, '', '/');
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) =>
        url === '/mainnet/census.json'
          ? { ok: true, text: async () => JSON.stringify(mainnetReport) }
          : { ok: false },
      ),
    );
  });

  it('shows only the loaded mainnet report and keeps research details collapsed', async () => {
    await renderReport();
    expect(screen.getByLabelText('Census dataset')).toHaveValue('live-mainnet-200');
    expect(screen.getByLabelText('Census dataset').querySelectorAll('option')).toHaveLength(1);
    const summary = screen.getByText('About this data');
    expect(summary.closest('details')).not.toHaveAttribute('open');
    fireEvent.click(summary);
    expect(summary.closest('details')).toHaveAttribute('open');
  });

  it('shows an empty state when no mainnet report is available', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new Error('offline')));
    render(<App />);
    await screen.findByRole('heading', { name: 'No mainnet report loaded' });
    expect(screen.getByLabelText('Census dataset')).toBeDisabled();
    expect(screen.queryByRole('img')).not.toBeInTheDocument();
    upload(mainnetReport);
    await screen.findByRole('heading', { name: 'Bitcoin Exposure Map' });
    expect(screen.getByLabelText('Census dataset')).toHaveValue('upload-report-json');
  });

  it.each(['regtest', 'testnet'])('rejects uploaded %s data', async (network) => {
    await renderReport();
    upload({ ...regtestReport, network });
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Only mainnet reports are supported.',
    );
    expect(screen.getByLabelText('Census dataset')).toHaveValue('live-mainnet-200');
  });

  it('initializes the treemap after clearing an initially empty filter', async () => {
    window.history.replaceState(null, '', '/?level=NOT_EXPOSED');
    await renderReport();
    fireEvent.click(screen.getByRole('button', { name: 'Reset Filters' }));
    const container = screen.getByRole('img', {
      name: 'Interactive BIP 362 UTXO exposure treemap',
    });
    expect(vi.mocked(echarts.init).mock.calls.some(([element]) => element === container)).toBe(
      true,
    );
  });

  it('restores the requested live dataset and metric after it loads', async () => {
    window.history.replaceState(null, '', '/?dataset=live-mainnet-200&metric=outputs');
    await renderReport();
    expect(screen.getByLabelText('Census dataset')).toHaveValue('live-mainnet-200');
    expect(new URLSearchParams(window.location.search).get('metric')).toBe('outputs');
  });

  it('renders uploaded unknown script types as text in every tooltip path', async () => {
    await renderReport();
    const payload = '<img src=x onerror="&#97;&#108;&#101;&#114;&#116;(1)">';
    upload({
      ...mainnetReport,
      rows: mainnetReport.rows.map((row) => ({ ...row, output_type: payload })),
    });
    await waitFor(() =>
      expect(screen.getByLabelText('Census dataset')).toHaveValue('upload-report-json'),
    );
    const chart = vi.mocked(echarts.init).mock.results[0].value;
    type TooltipData = { name: string; children?: TooltipData[] };
    type TreemapOption = {
      series: { type: string; data: TooltipData[] }[];
      tooltip: { formatter: (params: { data: TooltipData }) => string };
    };
    const calls = vi.mocked(chart.setOption).mock.calls as unknown[][];
    const option = (calls.map(([option]) => option) as TreemapOption[]).at(-1)!;
    const branch = option.series[0].data[0];
    for (const data of [branch, branch.children![0], { name: branch.name }]) {
      const tooltip = document.createElement('div');
      tooltip.innerHTML = option.tooltip.formatter({ data });
      expect(tooltip.querySelector('img')).toBeNull();
      expect(tooltip.textContent).toContain(payload.toUpperCase());
    }
  });

  it('switches chart views and rejects malformed uploads', async () => {
    await renderReport();
    fireEvent.click(screen.getByRole('button', { name: 'By UTXO Count' }));
    fireEvent.click(screen.getByRole('button', { name: 'Tabular View' }));
    expect(
      screen.queryByRole('img', { name: 'Interactive BIP 362 UTXO exposure treemap' }),
    ).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Show Treemap' }));
    expect(
      screen.getByRole('img', { name: 'Interactive BIP 362 UTXO exposure treemap' }),
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Bar chart' }));
    expect(
      screen.getByRole('img', {
        name: 'Stacked bar chart of exposure by script type and disclosure source',
      }),
    ).toBeInTheDocument();
    upload({ network: 'mainnet' });
    expect(await screen.findByRole('alert')).toHaveTextContent('Rejected Census Report');
  });
});
