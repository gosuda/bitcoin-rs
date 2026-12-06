import type { CensusReport } from '../types/census';
import { formatBtcWhole, formatInteger, formatRatioPercent, formatUsdApprox } from './format';
import { tileSegments, type ExposureSegment } from './story';

const WIDTH = 1200;
const HEIGHT = 675;
const SCALE = 2;
const MARGIN = 64;
const TILE_COLUMNS = 100;
const DISPLAY_FONT = '"Bricolage Grotesque Variable", sans-serif';
const TEXT_FONT = '"Geist Variable", sans-serif';
const MONO_FONT = '"IBM Plex Mono", monospace';
const INK = '#0e0f12';
const MUTED = '#7b808b';
const RED_DEEP = '#c20f2c';

export interface ShareCardInput {
  report: CensusReport;
  segments: readonly ExposureSegment[];
  usdPerBtc: number | null;
  host: string;
}

function roundedRect(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  size: number,
  radius: number,
): void {
  ctx.beginPath();
  ctx.roundRect(x, y, size, size, radius);
  ctx.fill();
}

export async function renderShareCard({
  report,
  segments,
  usdPerBtc,
  host,
}: ShareCardInput): Promise<HTMLCanvasElement> {
  await Promise.all([
    document.fonts.load(`800 150px ${DISPLAY_FONT}`),
    document.fonts.load(`500 36px ${TEXT_FONT}`),
    document.fonts.load(`400 20px ${MONO_FONT}`),
  ]);

  const canvas = document.createElement('canvas');
  canvas.width = WIDTH * SCALE;
  canvas.height = HEIGHT * SCALE;
  const ctx = canvas.getContext('2d');
  if (!ctx) {
    return canvas;
  }
  ctx.scale(SCALE, SCALE);

  ctx.fillStyle = '#ffffff';
  ctx.fillRect(0, 0, WIDTH, HEIGHT);
  const glow = ctx.createRadialGradient(WIDTH / 2, -120, 0, WIDTH / 2, -120, 760);
  glow.addColorStop(0, 'rgba(236, 61, 84, 0.26)');
  glow.addColorStop(1, 'rgba(236, 61, 84, 0)');
  ctx.fillStyle = glow;
  ctx.fillRect(0, 0, WIDTH, HEIGHT);

  const atRest = report.by_level.EXPOSED_AT_REST;
  const tiled = tileSegments(segments);

  ctx.textBaseline = 'alphabetic';
  ctx.fillStyle = INK;
  ctx.font = `600 24px ${TEXT_FONT}`;
  ctx.fillText('Bitcoin Exposure Map', MARGIN, 78);
  ctx.textAlign = 'right';
  ctx.fillStyle = MUTED;
  ctx.font = `400 20px ${MONO_FONT}`;
  ctx.fillText(`block ${formatInteger(BigInt(report.height))}`, WIDTH - MARGIN, 78);
  ctx.textAlign = 'left';

  ctx.font = `800 150px ${DISPLAY_FONT}`;
  ctx.letterSpacing = '-3px';
  ctx.fillStyle = RED_DEEP;
  let figureX = MARGIN - 4;
  formatBtcWhole(atRest.sats)
    .split(',')
    .forEach((group, index) => {
      if (index > 0) {
        ctx.fillText(',', figureX + 3, 248);
        figureX += ctx.measureText(',').width + 9;
      }
      ctx.fillText(group, figureX, 248);
      figureX += ctx.measureText(group).width;
    });
  ctx.fillStyle = INK;
  ctx.fillText('BTC', figureX + 30, 248);
  ctx.letterSpacing = '0px';

  ctx.font = `500 36px ${TEXT_FONT}`;
  ctx.fillStyle = INK;
  ctx.fillText('sits behind public keys anyone can already read on-chain.', MARGIN, 318);

  const stats = [`${formatRatioPercent(atRest.sats, report.total.sats)} of all bitcoin`];
  if (usdPerBtc !== null) {
    stats.push(`≈ ${formatUsdApprox(atRest.sats, usdPerBtc)}`);
  }
  ctx.font = `400 26px ${TEXT_FONT}`;
  ctx.fillStyle = MUTED;
  ctx.fillText(stats.join('   ·   '), MARGIN, 368);

  const gap = 2;
  const cell = (WIDTH - MARGIN * 2 + gap) / TILE_COLUMNS;
  let tile = 0;
  tiled.forEach(({ segment, tiles }) => {
    ctx.fillStyle = segment.color;
    for (let n = 0; n < tiles; n += 1) {
      const column = tile % TILE_COLUMNS;
      const row = Math.floor(tile / TILE_COLUMNS);
      roundedRect(ctx, MARGIN + column * cell, 418 + row * cell, cell - gap, 2.4);
      tile += 1;
    }
  });

  let legendX = MARGIN;
  ctx.font = `400 19px ${TEXT_FONT}`;
  for (const { segment } of tiled) {
    ctx.fillStyle = segment.color;
    roundedRect(ctx, legendX, 560, 13, 3);
    ctx.fillStyle = '#3b3e46';
    ctx.fillText(segment.label, legendX + 21, 572);
    legendX += 21 + ctx.measureText(segment.label).width + 28;
  }

  ctx.font = `400 19px ${MONO_FONT}`;
  ctx.fillStyle = MUTED;
  ctx.fillText(host, MARGIN, 628);
  ctx.textAlign = 'right';
  ctx.fillText('1 tile = 0.1% of all bitcoin', WIDTH - MARGIN, 628);
  ctx.textAlign = 'left';

  return canvas;
}

