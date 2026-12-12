/// <reference lib="es2024.promise" />
import { act, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ProvenanceFooter } from '../components/ProvenanceFooter';
import { ShareSheet } from '../components/ShareSheet';
import * as shareCard from '../lib/shareCard';
import { buildExposureSegments, buildShareText } from '../lib/story';
import { BUILTIN_DATASETS } from './fixtures';

const [archival, snapshot, mixed, sample] = BUILTIN_DATASETS;

function encodedCanvas(base64: string): HTMLCanvasElement {
  const canvas = document.createElement('canvas');
  canvas.toDataURL = () => `data:image/png;base64,${base64}`;
  return canvas;
}

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe('share image ownership', () => {
  it('disables a failed current image without letting an older rejection clear a newer image', async () => {
    const old = Promise.withResolvers<HTMLCanvasElement>();
    const failed = Promise.withResolvers<HTMLCanvasElement>();
    const stale = Promise.withResolvers<HTMLCanvasElement>();
    const current = Promise.withResolvers<HTMLCanvasElement>();
    vi.spyOn(shareCard, 'renderShareCard')
      .mockReturnValueOnce(old.promise)
      .mockReturnValueOnce(failed.promise)
      .mockReturnValueOnce(stale.promise)
      .mockReturnValueOnce(current.promise);
    const onClose = () => undefined;
    const archivalSegments = buildExposureSegments(archival.report.rows);
    const { container, rerender } = render(
      <ShareSheet open={false} onClose={onClose} report={archival.report}
        segments={archivalSegments} usdPerBtc={null} />,
    );
    const dialog = container.querySelector('dialog');
    if (!dialog) {
      throw new Error('Expected a share dialog');
    }
    dialog.showModal = () => { dialog.open = true; };
    const share = within(dialog);
    const show = (dataset: typeof archival, segments = buildExposureSegments(dataset.report.rows)) => {
      rerender(
        <ShareSheet open onClose={onClose} report={dataset.report} segments={segments} usdPerBtc={null} />,
      );
    };
    show(archival, archivalSegments);
    const download = share.getByRole('button', { name: 'Download image' });
    await act(async () => old.resolve(encodedCanvas('b2xk')));
    expect(share.getByRole('img')).toHaveAttribute('src', 'data:image/png;base64,b2xk');
    expect(download).toBeEnabled();

    show(snapshot);
    expect(share.queryByRole('img')).not.toBeInTheDocument();
    expect(download).toBeDisabled();
    await act(async () => failed.reject(new Error('font unavailable')));
    expect(share.queryByRole('img')).not.toBeInTheDocument();
    expect(download).toBeDisabled();
    expect(share.getByRole('status')).toHaveTextContent(/could not generate/i);

    show(archival, archivalSegments);
    show(mixed);
    await act(async () => current.resolve(encodedCanvas('bmV3')));
    await act(async () => stale.reject(new Error('stale font failure')));
    expect(share.queryByRole('status')).not.toBeInTheDocument();
    expect(share.getByRole('img')).toHaveAttribute('src', 'data:image/png;base64,bmV3');
    expect(download).toBeEnabled();
    const filenames: string[] = [];
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      filenames.push(this.download);
    });
    fireEvent.click(download);
    expect(filenames).toEqual(['bitcoin-exposure-102.png']);
  });
});

describe('shared exposure figures', () => {
  it.each([
    { name: 'complete history', dataset: archival, partial: false },
    { name: 'snapshot-only history', dataset: snapshot, partial: true },
  ])('reports zero detected exposure with the right qualification for $name', async ({ dataset, partial }) => {
    const fillText = vi.fn<CanvasRenderingContext2D['fillText']>();
    const context: Pick<
      CanvasRenderingContext2D,
      'scale' | 'fillRect' | 'createRadialGradient' | 'drawImage' | 'measureText' | 'fillText' | 'beginPath' | 'roundRect' | 'fill'
    > = {
      scale: vi.fn(),
      fillRect: vi.fn(),
      createRadialGradient: () => ({ addColorStop: vi.fn() }),
      drawImage: vi.fn(),
      measureText: (text) => ({ width: text.length * 10 }) as TextMetrics,
      fillText,
      beginPath: vi.fn(),
      roundRect: vi.fn(),
      fill: vi.fn(),
    };
    vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue(context as CanvasRenderingContext2D);
    vi.stubGlobal('Image', class {
      decode() {
        return Promise.resolve();
      }
    });
    const fonts = Object.getOwnPropertyDescriptor(document, 'fonts');
    Object.defineProperty(document, 'fonts', {
      configurable: true,
      value: { load: () => Promise.resolve([]) },
    });
    try {
      await shareCard.renderShareCard({
        report: dataset.report,
        segments: buildExposureSegments(dataset.report.rows),
        usdPerBtc: 100_000,
        host: '',
      });
    } finally {
      if (fonts) {
        Object.defineProperty(document, 'fonts', fonts);
      } else {
        Reflect.deleteProperty(document, 'fonts');
      }
    }
    const text = buildShareText(dataset.report);
    const cardText = fillText.mock.calls.map(([ink]) => ink).join('\n');
    for (const shared of [text, cardText]) {
      expect(shared).toMatch(/0\.00% of the UTXO set/);
      expect(/lower bound/i.test(shared)).toBe(partial);
      expect(/incomplete history/i.test(shared)).toBe(partial);
    }
  });
});

describe('provenance exports', () => {
  it.each([
    { dataset: archival, expected: 'regtest-200' },
    { dataset: sample, expected: 'signet-0-sample' },
  ])('retains the report identity and sample marker for every download in $dataset.id', ({ dataset, expected }) => {
    vi.useFakeTimers();
    vi.stubGlobal('URL', class extends URL {
      static createObjectURL() { return 'blob:http://localhost/report'; }
      static revokeObjectURL() { return undefined; }
    });
    const downloads: string[] = [];
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      downloads.push(this.download);
    });
    const treemapChart = { getDataURL: () => 'data:image/png;base64,Y2hhcnQ=' };
    render(<ProvenanceFooter dataset={dataset} treemapChart={treemapChart} />);
    for (const name of ['Download Report JSON', 'Download Breakdown CSV', 'Export Treemap PNG']) {
      fireEvent.click(screen.getByRole('button', { name }));
    }
    vi.runOnlyPendingTimers();
    expect(downloads).toEqual([
      `exposure-census-${expected}.json`,
      `exposure-breakdown-${expected}.csv`,
      `exposure-map-${expected}.png`,
    ]);
  });
});
