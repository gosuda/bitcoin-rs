import { useEffect, useState } from 'react';
import type { CensusReport } from '../types/census';
import { BITCOIN_RS_REPO_URL } from '../lib/brand';
import {
  formatBtcExact,
  formatBtcWhole,
  formatInteger,
  formatRatioPercent,
  formatUsdApprox,
} from '../lib/format';

interface HeroProps {
  report: CensusReport;
  usdPerBtc: number | null;
  onShare: () => void;
}

const COUNT_UP_MS = 1400;

function prefersReducedMotion(): boolean {
  return (
    typeof window.matchMedia !== 'function' ||
    window.matchMedia('(prefers-reduced-motion: reduce)').matches
  );
}

function useCountUp(target: number): number {
  const [value, setValue] = useState(() => (prefersReducedMotion() ? target : 0));

  useEffect(() => {
    if (prefersReducedMotion()) {
      setValue(target);
      return;
    }
    let frame = 0;
    const start = performance.now();
    const tick = (now: number) => {
      const progress = Math.min(1, (now - start) / COUNT_UP_MS);
      const eased = 1 - Math.pow(1 - progress, 4);
      setValue(Math.round(target * eased));
      if (progress < 1) {
        frame = requestAnimationFrame(tick);
      }
    };
    frame = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frame);
  }, [target]);

  return value;
}

export function Hero({ report, usdPerBtc, onShare }: HeroProps) {
  const atRest = report.by_level.EXPOSED_AT_REST;
  const wholeBtc = Number(atRest.sats / 100_000_000n);
  const shown = useCountUp(wholeBtc);

  return (
    <section className="hero" aria-labelledby="hero-title">
      <div className="hero-eyebrow">
        <h1 id="hero-title">Bitcoin Exposure Map</h1>
        <a href={BITCOIN_RS_REPO_URL} target="_blank" rel="noreferrer">
          by bitcoin-rs
        </a>
      </div>
      <p className="hero-figure" title={formatBtcExact(atRest.sats)}>
        <span className="visually-hidden">{formatBtcWhole(atRest.sats)} BTC</span>
        <span className="hero-number" aria-hidden="true">
          {formatInteger(BigInt(shown))
            .split(',')
            .map((group, index) => (
              <span key={index} className="hero-group">
                {group}
              </span>
            ))}
        </span>
        <span className="hero-unit" aria-hidden="true">
          BTC
        </span>
      </p>
      <p className="hero-lede">sits behind public keys anyone can already read on-chain.</p>
      <p className="hero-context">
        A public key is all a large enough quantum computer would need to derive the private key.
        That machine does not exist yet. These are the coins it would reach first.
      </p>
      <ul className="hero-stats">
        <li>
          <strong>{formatRatioPercent(atRest.sats, report.total.sats)}</strong> of all bitcoin
        </li>
        {usdPerBtc !== null && (
          <li>
            <strong>≈ {formatUsdApprox(atRest.sats, usdPerBtc)}</strong> at today’s price
          </li>
        )}
        <li>
          <strong>{formatInteger(atRest.outputs)}</strong> unspent outputs
        </li>
        {!report.history_complete && <li>Lower bound from snapshot-only evidence</li>}
      </ul>
      <div className="hero-actions">
        <button type="button" className="btn-ink" onClick={onShare}>
          Share this
        </button>
        <a className="btn-quiet" href="#census">
          Explore the data
        </a>
      </div>
    </section>
  );
}

