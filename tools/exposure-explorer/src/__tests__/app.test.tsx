import { fireEvent, render, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('echarts', async (importOriginal) => {
  const actual = await importOriginal<typeof import('echarts')>();
  const mockChart = {
    setOption: vi.fn(),
    resize: vi.fn(),
    dispose: vi.fn(),
    on: vi.fn(),
    off: vi.fn(),
    getDataURL: vi.fn(() => 'data:image/png;base64,ZmFrZQ=='),
  };
  return {
    format: actual.format,
    init: vi.fn(() => mockChart),
  };
});

import App from '../App';
import * as echarts from 'echarts';
import regtestReport from '../data/regtest-200-full.json';

describe('Bitcoin Exposure Map UI', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.history.replaceState(null, '', '/');
    vi.stubGlobal(
      'fetch',
      vi.fn().mockRejectedValue(new Error('no companion endpoints in unit test')),
    );
  });

  it('initializes the treemap after clearing an initially empty filter', () => {
    window.history.replaceState(null, '', '/?level=NOT_EXPOSED');
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: 'Reset Filters' }));
    const container = screen.getByRole('img', {
      name: 'Interactive BIP 362 UTXO exposure treemap',
    });
    expect(vi.mocked(echarts.init).mock.calls.some(([element]) => element === container)).toBe(true);
  });

  it('restores the requested live dataset after it loads', async () => {
    window.history.replaceState(null, '', '/?dataset=live-mainnet-200&metric=outputs');
    vi.stubGlobal('fetch', vi.fn(async (url: string) =>
      url === '/mainnet/census.json'
        ? { ok: true, text: async () => JSON.stringify({ ...regtestReport, network: 'mainnet' }) }
        : { ok: false },
    ));
    render(<App />);
    expect(await screen.findByRole('tab', { name: /Mainnet 200/ })).toHaveAttribute('aria-selected', 'true');
    expect(new URLSearchParams(window.location.search).get('dataset')).toBe('live-mainnet-200');
  });

  it('renders uploaded unknown script types as text in every tooltip path', async () => {
    render(<App />);
    const payload = '<img src=x onerror="&#97;&#108;&#101;&#114;&#116;(1)">';
    const raw = { ...regtestReport, rows: regtestReport.rows.map((row) => ({ ...row, output_type: payload })) };
    const file = new File([], 'unknown.json', { type: 'application/json' });
    Object.defineProperty(file, 'text', { value: async () => JSON.stringify(raw) });
    fireEvent.change(screen.getByLabelText('Load exposure-census JSON file'), { target: { files: [file] } });
    await screen.findByRole('tab', { name: /unknown.json/ });
    const chart = vi.mocked(echarts.init).mock.results[0].value;
    type TooltipData = { name: string; children?: TooltipData[] };
    type TreemapOption = {
      series: { type: string; data: TooltipData[] }[];
      tooltip: { formatter: (params: { data: TooltipData }) => string };
    };
    const calls = vi.mocked(chart.setOption).mock.calls as unknown[][];
    const options = calls.map(([option]) => option) as TreemapOption[];
    const option = options.filter((option) => option.series?.[0]?.type === 'treemap').at(-1)!;
    const branch = option.series[0].data[0];
    for (const data of [branch, branch.children![0], { name: branch.name }]) {
      const tooltip = document.createElement('div');
      tooltip.innerHTML = option.tooltip.formatter({ data });
      expect(tooltip.querySelector('img')).toBeNull();
      expect(tooltip.textContent).toContain(payload.toUpperCase());
    }
  });

  it('renders Core regtest-200 fixture and switches between full history and snapshot-only', () => {
    render(<App />);

    expect(screen.getByText('Bitcoin Exposure Map')).toBeInTheDocument();
    expect(screen.getAllByText('8,725.00000000 BTC').length).toBeGreaterThan(0);
    expect(screen.getByText('Complete Active-Chain History')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('tab', { name: /Regtest 200 · Snapshot/i }));
    expect(screen.getByText('Snapshot-Only Evidence (Partial)')).toBeInTheDocument();
  });

  it('toggles metric, tabular treemap view, legacy comparison, and zero categories', () => {
    render(<App />);

    fireEvent.click(screen.getByRole('button', { name: 'By UTXO Count' }));
    fireEvent.click(screen.getByRole('button', { name: 'Tabular View' }));
    expect(screen.getByText('Disclosure Source')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('tab', { name: /Sample · Schema Demo/i }));
    expect(
      screen.getAllByText('SAMPLE FIXTURE — NOT MAINNET DATA').length,
    ).toBeGreaterThan(0);
    expect(screen.getByText('Earlier Binary Census Exposed')).toBeInTheDocument();

    const zeroToggle = screen.getByLabelText(
      /Show zero-valued canonical script types/i,
    );
    fireEvent.click(zeroToggle);
    expect(screen.getByRole('button', { name: 'P2SH' })).toBeInTheDocument();
  });

  it('rejects malformed uploaded JSON with a visible validation error', async () => {
    render(<App />);
    const input = screen.getByLabelText(
      'Load exposure-census JSON file',
    ) as HTMLInputElement;

    const badFile = new File(['{"network":"regtest"}'], 'bad.json', {
      type: 'application/json',
    });
    // Polyfill File.text() in jsdom if missing
    if (!badFile.text) {
      Object.defineProperty(badFile, 'text', {
        value: async () => '{"network":"regtest"}',
      });
    }

    fireEvent.change(input, { target: { files: [badFile] } });
    expect(await screen.findByRole('alert')).toHaveTextContent(
      /Rejected Census Report/i,
    );
  });
});
