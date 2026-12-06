import { memo, useMemo, useState, type CSSProperties } from 'react';
import type { Totals } from '../types/census';
import { formatBtcWhole, formatInteger, formatRatioPercent } from '../lib/format';
import {
  TILE_COUNT,
  tileSegments,
  type ExposureSegment,
  type SegmentId,
  type TiledSegment,
} from '../lib/story';

interface SupplyMapProps {
  segments: readonly ExposureSegment[];
  total: Totals;
}

interface TileGridProps {
  tiled: readonly TiledSegment[];
  active: SegmentId | null;
  label: string;
}

const TileGrid = memo(function TileGrid({ tiled, active, label }: TileGridProps) {
  const tiles = tiled.flatMap(({ segment, tiles: count }) =>
    Array.from({ length: count }, () => segment),
  );

  return (
    <div className="tile-grid" role="img" aria-label={label} data-active={active ?? undefined}>
      {tiles.map((segment, index) => (
        <i
          key={index}
          className={segment.atRest ? 'tile hot' : 'tile'}
          data-seg={segment.id}
          style={{ '--seg': segment.color, '--i': index } as CSSProperties}
        />
      ))}
    </div>
  );
});

export function SupplyMap({ segments, total }: SupplyMapProps) {
  const [hovered, setHovered] = useState<SegmentId | null>(null);
  const [pinned, setPinned] = useState<SegmentId | null>(null);
  const tiled = useMemo(() => tileSegments(segments), [segments]);
  const satsPerTile = total.sats / BigInt(TILE_COUNT);
  const label = tiled
    .map(
      ({ segment }) =>
        `${segment.label}: ${formatRatioPercent(segment.total.sats, total.sats)} of all bitcoin`,
    )
    .join('. ');

  return (
    <section className="supply-map" aria-labelledby="map-title">
      <div className="map-head">
        <h2 id="map-title">All bitcoin in {formatInteger(BigInt(TILE_COUNT))} tiles</h2>
        <p className="mono">1 tile = 0.1% ≈ {formatBtcWhole(satsPerTile)} BTC</p>
      </div>
      <TileGrid tiled={tiled} active={hovered ?? pinned} label={label} />
      <ul className="map-legend">
        {tiled.map(({ segment }) => (
          <li key={segment.id}>
            <button
              type="button"
              aria-pressed={pinned === segment.id}
              onMouseEnter={() => setHovered(segment.id)}
              onMouseLeave={() => setHovered(null)}
              onFocus={() => setHovered(segment.id)}
              onBlur={() => setHovered(null)}
              onClick={() => setPinned((current) => (current === segment.id ? null : segment.id))}
            >
              <span
                className="legend-dot"
                style={{ '--seg': segment.color } as CSSProperties}
                aria-hidden="true"
              />
              <span>{segment.label}</span>
              <span className="legend-value mono">
                <span className="legend-btc">{formatBtcWhole(segment.total.sats)} BTC · </span>
                {formatRatioPercent(segment.total.sats, total.sats)}
              </span>
            </button>
          </li>
        ))}
      </ul>
    </section>
  );
}

