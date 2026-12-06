import { memo, useMemo, useState, type CSSProperties } from 'react';
import type { Totals } from '../types/census';
import type { FilterState } from '../lib/aggregate';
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
  onViewRows: (filter: FilterState) => void;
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

function ArrowIcon() {
  return (
    <svg width="18" height="18" viewBox="0 0 18 18" fill="none" aria-hidden="true">
      <path
        d="M3.5 9h11m0 0-4.5-4.5M14.5 9 10 13.5"
        stroke="currentColor"
        strokeWidth="1.6"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function SupplyMap({ segments, total, onViewRows }: SupplyMapProps) {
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
      <ul className="ledger">
        {tiled.map(({ segment }) => (
          <li
            key={segment.id}
            onMouseEnter={() => setHovered(segment.id)}
            onMouseLeave={() => setHovered(null)}
          >
            <button
              type="button"
              className="ledger-name"
              aria-pressed={pinned === segment.id}
              onFocus={() => setHovered(segment.id)}
              onBlur={() => setHovered(null)}
              onClick={() => setPinned((current) => (current === segment.id ? null : segment.id))}
            >
              <span
                className="legend-dot"
                style={{ '--seg': segment.color } as CSSProperties}
                aria-hidden="true"
              />
              {segment.label}
            </button>
            <p className="ledger-body">{segment.body}</p>
            <div className="ledger-amount">
              <span className="ledger-figure">
                {formatBtcWhole(segment.total.sats)}
                <small>BTC</small>
              </span>
              <span className="ledger-meta mono">
                {formatRatioPercent(segment.total.sats, total.sats)}
                <span className="ledger-outputs">
                  {' '}
                  · {formatInteger(segment.total.outputs)} outputs
                </span>
              </span>
            </div>
            <button
              type="button"
              className="ledger-link"
              aria-label={`Show ${segment.label} rows in the census`}
              onClick={() => onViewRows(segment.filter)}
            >
              <ArrowIcon />
            </button>
          </li>
        ))}
      </ul>
    </section>
  );
}
