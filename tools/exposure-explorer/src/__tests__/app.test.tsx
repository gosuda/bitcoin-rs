import { fireEvent, render, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('echarts', () => {
  const mockChart = {
    setOption: vi.fn(),
    resize: vi.fn(),
    dispose: vi.fn(),
    on: vi.fn(),
    off: vi.fn(),
    getDataURL: vi.fn(() => 'data:image/png;base64,ZmFrZQ=='),
  };
  return {
    init: vi.fn(() => mockChart),
  };
});

import App from '../App';

describe('Bitcoin Exposure Map UI', () => {
  beforeEach(() => {
    window.history.replaceState(null, '', '/');
    vi.stubGlobal(
      'fetch',
      vi.fn().mockRejectedValue(new Error('no companion endpoints in unit test')),
    );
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
