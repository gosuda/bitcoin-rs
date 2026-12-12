import type { CensusReport } from '../types/census';
import { BITCOIN_RS_LOGO_URL, BITCOIN_RS_REPO_LABEL } from './brand';
import { formatBtcWhole, formatInteger, formatUsdApprox } from './format';
import { formatAtRestShare, tileSegments, type ExposureSegment } from './story';

const WIDTH = 1200;
const HEIGHT = 675;
const SCALE = 2;
const MARGIN = 64;
const TILE_COLUMNS = 100;
const DISPLAY_FONT = '"Bricolage Grotesque Variable", sans-serif';
const TEXT_FONT = '"Geist Variable", sans-serif';
const MONO_FONT = '"IBM Plex Mono", monospace';
const INK = '#0e0f12';
const INK_SOFT = '#3b3e46';
const RED_DEEP = '#c20f2c';

export interface ShareCardInput {
  report: CensusReport;
  segments: readonly ExposureSegment[];
  usdPerBtc: number | null;
  host: string;
}

async function loadImage(url: string): Promise<HTMLImageElement> {
  const image = new Image();
  image.src = url;
  await image.decode();
  return image;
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
  const [logo] = await Promise.all([
    loadImage(BITCOIN_RS_LOGO_URL),
    document.fonts.load(`800 150px ${DISPLAY_FONT}`),
    document.fonts.load(`500 36px ${TEXT_FONT}`),
    document.fonts.load(`400 20px ${MONO_FONT}`),
  ]);

  const canvas = document.createElement('canvas');
  canvas.width = WIDTH * SCALE;
  canvas.height = HEIGHT * SCALE;
  const ctx = canvas.getContext('2d');
  if (!ctx) {
    throw new Error('Canvas 2D is unavailable');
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
  ctx.drawImage(logo, MARGIN, 42, 52, 52);
  ctx.fillStyle = INK;
  ctx.font = `600 25px ${TEXT_FONT}`;
  ctx.fillText('bitcoin-rs', MARGIN + 66, 78);
  const brandWidth = ctx.measureText('bitcoin-rs').width;
  ctx.fillStyle = INK_SOFT;
  ctx.font = `400 25px ${TEXT_FONT}`;
  ctx.fillText('Bitcoin Exposure Map', MARGIN + 66 + brandWidth + 16, 78);
  ctx.textAlign = 'right';
  ctx.fillStyle = INK_SOFT;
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
  ctx.fillText('detected behind public keys anyone can already read on-chain.', MARGIN, 318);

  const stats = [formatAtRestShare(report)];
  if (usdPerBtc !== null) {
    stats.push(`≈ ${formatUsdApprox(atRest.sats, usdPerBtc)}`);
  }
  ctx.font = `400 26px ${TEXT_FONT}`;
  ctx.fillStyle = INK_SOFT;
  ctx.fillText(stats.join('   ·   '), MARGIN, 368, WIDTH - MARGIN * 2);

  const tileTopAtRest = 418;
  const captionBaselineAtRest = 545;
  const legendFirstBaselineAtRest = 572;
  const legendRowStep = 26;
  const footerBaseline = 628;
  const minTileTop = 390;
  ctx.font = `400 19px ${TEXT_FONT}`;
  const legendLabelWidths = tiled.map(({ segment }) => ctx.measureText(segment.label).width);
  let legendRows = 1;
  let legendMeasureX = MARGIN;
  legendLabelWidths.forEach((labelWidth) => {
    if (legendMeasureX > MARGIN && legendMeasureX + 21 + labelWidth > WIDTH - MARGIN) {
      legendRows += 1;
      legendMeasureX = MARGIN;
    }
    legendMeasureX += 21 + labelWidth + 28;
  });
  const lastLegendBaselineAtRest = legendFirstBaselineAtRest + (legendRows - 1) * legendRowStep;
  const shiftUp = Math.min(
    tileTopAtRest - minTileTop,
    Math.max(0, lastLegendBaselineAtRest - (footerBaseline - 28)),
  );
  const tileTop = tileTopAtRest - shiftUp;
  const captionBaseline = captionBaselineAtRest - shiftUp;
  const legendFirstBaseline = legendFirstBaselineAtRest - shiftUp;

  const gap = 2;
  const cell = (WIDTH - MARGIN * 2 + gap) / TILE_COLUMNS;
  let tile = 0;
  tiled.forEach(({ segment, tiles }) => {
    ctx.fillStyle = segment.color;
    for (let n = 0; n < tiles; n += 1) {
      const column = tile % TILE_COLUMNS;
      const row = Math.floor(tile / TILE_COLUMNS);
      roundedRect(ctx, MARGIN + column * cell, tileTop + row * cell, cell - gap, 2.4);
      tile += 1;
    }
  });

  ctx.font = `400 17px ${MONO_FONT}`;
  ctx.fillStyle = INK_SOFT;
  ctx.textAlign = 'right';
  ctx.fillText('1 tile = 0.1% of the UTXO set', WIDTH - MARGIN, captionBaseline);
  ctx.textAlign = 'left';

  let legendX = MARGIN;
  let legendBaseline = legendFirstBaseline;
  ctx.font = `400 19px ${TEXT_FONT}`;
  tiled.forEach(({ segment }, index) => {
    const labelWidth = legendLabelWidths[index] ?? 0;
    if (legendX > MARGIN && legendX + 21 + labelWidth > WIDTH - MARGIN) {
      legendX = MARGIN;
      legendBaseline += legendRowStep;
    }
    ctx.fillStyle = segment.color;
    roundedRect(ctx, legendX, legendBaseline - 12, 13, 3);
    ctx.fillStyle = INK_SOFT;
    ctx.fillText(segment.label, legendX + 21, legendBaseline);
    legendX += 21 + labelWidth + 28;
  });

  ctx.font = `400 19px ${MONO_FONT}`;
  ctx.fillStyle = INK_SOFT;
  ctx.textAlign = 'right';
  ctx.fillText(BITCOIN_RS_REPO_LABEL, WIDTH - MARGIN, footerBaseline);
  ctx.textAlign = 'left';
  ctx.fillStyle = INK_SOFT;
  ctx.fillText(host, MARGIN, footerBaseline);

  return canvas;
}

