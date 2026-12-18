import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('echarts', async (importOriginal) => {
  const actual = await importOriginal<typeof import('echarts')>();
  return {
    format: actual.format,
    init: vi.fn(() => ({
      setOption: vi.fn(),
      resize: vi.fn(),
      getWidth: vi.fn(() => 0),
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
import regtestMixed from './fixtures/regtest-102-p2pk.json';
import { SYNTHETIC_LEGACY_SCHEMA_SAMPLE } from './fixtures/sampleSchemaDemo';

const mainnetReport = { ...regtestReport, network: 'mainnet' };

function mockCensusFetch(payload: unknown) {
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string) =>
      url === '/mainnet/census.json'
        ? { ok: true, headers: { get: () => 'application/json' }, text: async () => JSON.stringify(payload) }
        : { ok: false },
    ),
  );
}

async function renderReport() {
  render(<App />);
  await screen.findByRole('heading', { name: 'Bitcoin Exposure Map' });
}

describe('Bitcoin Exposure Map UI', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.history.replaceState(null, '', '/');
    mockCensusFetch(mainnetReport);
  });

  it('shows only the loaded mainnet report without an external file upload control', async () => {
    await renderReport();
    const main = screen.getByRole('main');
    expect(
      within(main).getByRole('heading', { name: 'Bitcoin Exposure Map' }),
    ).toBeInTheDocument();
    expect(screen.getByLabelText('Census dataset')).toHaveValue('live-mainnet-200');
    expect(screen.getByLabelText('Census dataset').querySelectorAll('option')).toHaveLength(1);
    expect(screen.queryByLabelText('Load exposure-census JSON file')).not.toBeInTheDocument();
    const summary = screen.getByText('About this data');
    expect(summary.closest('details')).not.toHaveAttribute('open');
    fireEvent.click(summary);
    expect(summary.closest('details')).toHaveAttribute('open');
  });

  it('shows an empty state when no mainnet report is available', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new Error('offline')));
    render(<App />);
    await screen.findByRole('heading', { name: 'No mainnet report available' });
    expect(screen.getByLabelText('Census dataset')).toBeDisabled();
    expect(screen.queryByRole('img')).not.toBeInTheDocument();
  });

  it('ignores a development HTML fallback as an absent census', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) =>
        url === '/mainnet/census.json'
          ? {
              ok: true,
              headers: { get: () => 'text/html' },
              text: async () => '<!doctype html>',
            }
          : { ok: false },
      ),
    );
    render(<App />);
    const heading = await screen.findByRole('heading', { name: 'No mainnet report available' });
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    expect(screen.getByRole('main')).toContainElement(heading);
  });

  it.each(['regtest', 'testnet'])('rejects %s census payloads', async (network) => {
    mockCensusFetch({ ...regtestReport, network });
    render(<App />);
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Only mainnet reports are supported.');
    expect(alert.querySelector('ul')).toBeNull();
    expect(screen.getByLabelText('Census dataset')).toBeDisabled();
  });

  it('rejects malformed census payloads with validation error', async () => {
    mockCensusFetch({ network: 'mainnet' });
    render(<App />);
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Rejected Census Report');
    expect(alert.querySelectorAll('li').length).toBeGreaterThan(0);
  });

  it('ignores incomplete node status without rejecting the census', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        if (url === '/mainnet/census.json') {
          return {
            ok: true,
            headers: { get: () => 'application/json' },
            text: async () => JSON.stringify(mainnetReport),
          };
        }
        if (url === '/api/node-status.json') {
          return { ok: true, json: async () => ({ network: 'mainnet', blocks: 1 }) };
        }
        return { ok: false };
      }),
    );
    render(<App />);
    await screen.findByRole('heading', { name: 'Bitcoin Exposure Map' });
    expect(screen.queryByRole('status')).not.toBeInTheDocument();
  });

  it('resets a script filter absent from the loaded report', async () => {
    window.history.replaceState(null, '', '/?type=bogus');
    await renderReport();
    expect(
      await screen.findByRole('img', { name: 'Interactive BIP 362 UTXO exposure treemap' }),
    ).toBeInTheDocument();
    expect(screen.getByLabelText('Filter by script type')).toHaveValue('ALL');
    await waitFor(() => expect(new URLSearchParams(window.location.search).has('type')).toBe(false));
  });

  it('shows zero-valued canonical script types only on request', async () => {
    await renderReport();
    expect(screen.queryByRole('button', { name: 'P2SH' })).not.toBeInTheDocument();
    fireEvent.click(screen.getByLabelText('Show zero-valued canonical script types'));
    expect(screen.getByRole('button', { name: 'P2SH' })).toBeInTheDocument();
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

  it('renders unknown script types as text in the treemap tooltip', async () => {
    const payload = '<img src=x onerror="&#97;&#108;&#101;&#114;&#116;(1)">';
    mockCensusFetch({
      ...mainnetReport,
      rows: mainnetReport.rows.map((row) => ({ ...row, output_type: payload })),
    });
    await renderReport();
    await waitFor(() =>
      expect(screen.getByLabelText('Census dataset')).toHaveValue('live-mainnet-200'),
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

  it('narrows a script selection to the clicked leaf and clears only the full matching tuple', async () => {
    mockCensusFetch({ ...SYNTHETIC_LEGACY_SCHEMA_SAMPLE, network: 'mainnet', height: 965000 });
    await renderReport();
    fireEvent.click(screen.getByRole('button', { name: 'P2PKH' }));
    const script = screen.getByLabelText('Filter by script type');
    const level = screen.getByLabelText('Filter by exposure level');
    const source = screen.getByLabelText('Filter by disclosure source');
    const selected = [
      [script, 'p2pkh'],
      [level, 'EXPOSED_AT_REST'],
      [source, 'historical'],
    ] as const;
    const clickLeaf = () => {
      const chart = vi.mocked(echarts.init).mock.results.at(-1)?.value;
      if (!chart) {
        throw new Error('Expected the visible treemap');
      }
      const calls: readonly (readonly unknown[])[] = vi.mocked(chart.on).mock.calls;
      const handler = calls.filter(([event]) => event === 'click').at(-1)?.[1];
      if (typeof handler !== 'function') {
        throw new Error('Expected the visible treemap to handle click events');
      }
      act(() => handler({
        data: { scriptType: 'p2pkh', level: 'EXPOSED_AT_REST', source: 'historical' },
      }));
    };
    expect(script).toHaveValue('p2pkh');
    for (const [field] of selected) {
      clickLeaf();
      for (const [control, matchingValue] of selected) {
        expect(control).toHaveValue(matchingValue);
      }
      fireEvent.change(field, { target: { value: 'ALL' } });
    }
    clickLeaf();
    const map = screen.getByRole('region', { name: 'Exposure Map' });
    fireEvent.click(within(map).getByRole('button', { name: 'Tabular View' }));
    const [, ...matched] = within(within(map).getByRole('table')).getAllByRole('row');
    expect(matched).toHaveLength(1);
    expect(within(matched[0]).getByRole('cell', { name: 'P2PKH' })).toBeInTheDocument();
    expect(within(matched[0]).getByRole('cell', { name: '80' })).toBeInTheDocument();
    fireEvent.click(within(map).getByRole('button', { name: 'Show Treemap' }));

    clickLeaf();
    for (const [control] of selected) {
      expect(control).toHaveValue('ALL');
    }
  });

  it('keeps an untiled positive segment in the ledger without dimming every tile', async () => {
    mockCensusFetch({ ...regtestMixed, network: 'mainnet' });
    await renderReport();
    const grid = screen.getByRole('img', { name: /Other exposed scripts: .* of the UTXO set/ });
    expect(grid.querySelector('[data-seg="other_at_rest"]')).toBeNull();
    const untiled = screen.getByRole('button', { name: 'Other exposed scripts' });
    const ledgerRow = untiled.closest('li');
    if (!ledgerRow) {
      throw new Error('Expected the positive multisig segment in the supply ledger');
    }
    expect(within(ledgerRow).getByText(/\b1 outputs\b/)).toBeInTheDocument();
    expect(within(ledgerRow).getByRole('button', {
      name: 'Show Other exposed scripts rows in the census',
    })).toBeInTheDocument();
    fireEvent.mouseEnter(ledgerRow);
    expect(grid).not.toHaveAttribute('data-active');
    fireEvent.mouseLeave(ledgerRow);
    fireEvent.focus(untiled);
    expect(grid).not.toHaveAttribute('data-active');
    fireEvent.click(untiled);
    fireEvent.blur(untiled);
    expect(grid).not.toHaveAttribute('data-active');
    fireEvent.focus(screen.getByRole('button', { name: 'Reused addresses' }));
    expect(grid).toHaveAttribute('data-active', 'reused');
  });

  it('keeps zero-sat rows visible in Tabular View', async () => {
    const total = { outputs: mainnetReport.total.outputs + 1, sats: 0 };
    mockCensusFetch({
      ...mainnetReport,
      total,
      by_level: {
        ...mainnetReport.by_level,
        EXPOSED_ON_SPEND: {
          ...mainnetReport.by_level.EXPOSED_ON_SPEND,
          outputs: mainnetReport.by_level.EXPOSED_ON_SPEND.outputs + 1,
          sats: 0,
        },
      },
      snapshot: {
        ...mainnetReport.snapshot,
        total,
      },
      rows: [
        ...mainnetReport.rows.map((row) => ({ ...row, sats: 0 })),
        { ...mainnetReport.rows[0], outputs: 1, sats: 0 },
      ],
    });
    await renderReport();
    const panel = screen.getByRole('region', { name: 'Exposure Map' });
    expect(within(panel).queryByRole('table')).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Tabular View' }));
    const refreshedPanel = screen.getByRole('region', { name: 'Exposure Map' });
    const table = within(refreshedPanel).getByRole('table');
    expect(table.querySelectorAll('tbody tr')).toHaveLength(2);
  });

  it('switches treemap, tabular view, and bar chart cleanly', async () => {
    await renderReport();
    fireEvent.click(screen.getByRole('button', { name: 'By UTXO Count' }));
    expect(screen.getByRole('button', { name: 'By UTXO Count' })).toHaveClass('active');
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
  });
});
