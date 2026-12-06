import type { DatasetDescriptor, Totals } from '../types/census';
import { formatBtcWhole, formatInteger, formatRatioPercent, shortHash } from '../lib/format';
import type { FilterState } from '../lib/aggregate';
import { BITCOIN_RS_LOGO_URL, BITCOIN_RS_REPO_URL } from '../lib/brand';
import { GitHubIcon } from './GitHubIcon';
import type { ExposureSegment, SegmentId } from '../lib/story';

interface StoryCardsProps {
  dataset: DatasetDescriptor;
  segments: readonly ExposureSegment[];
  total: Totals;
  onViewRows: (filter: FilterState) => void;
}

const STORIES: { id: SegmentId; body: string }[] = [
  {
    id: 'p2pk',
    body: 'The first bitcoin outputs paid straight to a public key, with no hash in front of it. Satoshi-era block rewards still sit in this format.',
  },
  {
    id: 'reused',
    body: 'Spending from an address publishes its key for good. Whatever is still held there, and whatever arrives later, sits behind a known key.',
  },
  {
    id: 'taproot',
    body: 'Taproot outputs carry their key in the open by design. The newest format has the same exposure as the oldest.',
  },
  {
    id: 'on_spend',
    body: 'These keys are still behind a hash. They become public the moment the owner broadcasts a spend.',
  },
];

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

export function StoryCards({ dataset, segments, total, onViewRows }: StoryCardsProps) {
  const { report, reproduceCommand } = dataset;
  const stories = STORIES.flatMap((story) => {
    const segment = segments.find((candidate) => candidate.id === story.id);
    return segment && segment.total.sats > 0n ? [{ ...story, segment }] : [];
  });

  return (
    <section className="stories" aria-labelledby="stories-title">
      <div className="section-head">
        <h2 id="stories-title">Where the exposure comes from</h2>
        <p>Three ways a public key ends up on-chain before its coins move.</p>
      </div>

      <div className="story-grid">
        {stories.map(({ id, body, segment }) => (
          <article key={id} className={`story story-${id}`}>
            <h3>{segment.label}</h3>
            <p>{body}</p>
            <div className="story-figure">
              {formatBtcWhole(segment.total.sats)}
              <small>BTC</small>
            </div>
            <div className="story-foot">
              <span className="mono">
                {formatRatioPercent(segment.total.sats, total.sats)} of supply ·{' '}
                {formatInteger(segment.total.outputs)} outputs
              </span>
              <button
                type="button"
                className="story-link"
                aria-label={`Show ${segment.label} rows in the census`}
                onClick={() => onViewRows(segment.filter)}
              >
                <ArrowIcon />
              </button>
            </div>
          </article>
        ))}
      </div>

      <article className="verify">
        <div>
          <img
            className="verify-logo"
            src={BITCOIN_RS_LOGO_URL}
            alt=""
            width={56}
            height={56}
          />
          <h3>Counted with bitcoin-rs</h3>
          <p>
            bitcoin-rs is an independent Bitcoin full node and embeddable Rust workspace. Its
            census tool produced every figure on this page, anchored to a block and a UTXO set
            commitment. Run it against your own node and compare.
          </p>
          <div className="verify-links">
            <a className="verify-star" href={BITCOIN_RS_REPO_URL} target="_blank" rel="noreferrer">
              <GitHubIcon />
              Star on GitHub
            </a>
            <a
              href="https://github.com/gosuda/bitcoin-rs/blob/dev/tools/exposure-census/README.md"
              target="_blank"
              rel="noreferrer"
            >
              Method
            </a>
            <a
              href="https://github.com/duncan0k/bips/blob/e6550b9fc0383959ad75ec54017d8ceda4a41b08/bip-0362.md"
              target="_blank"
              rel="noreferrer"
            >
              BIP 362 draft
            </a>
            <a
              href="https://delvingbitcoin.org/t/standardizing-an-exposure-classification-for-existing-outputs-pre-bip/2866"
              target="_blank"
              rel="noreferrer"
            >
              Discussion
            </a>
          </div>
        </div>
        <dl className="verify-facts mono">
          <div>
            <dt>Block</dt>
            <dd>{formatInteger(BigInt(report.height))}</dd>
          </div>
          <div>
            <dt>Hash</dt>
            <dd title={report.block_hash}>{shortHash(report.block_hash, 12, 10)}</dd>
          </div>
          <div>
            <dt>UTXO commitment</dt>
            <dd title={report.hash_serialized_3}>{shortHash(report.hash_serialized_3, 12, 10)}</dd>
          </div>
          <div className="verify-command">
            <dt>Reproduce</dt>
            <dd>
              <code>{reproduceCommand}</code>
            </dd>
          </div>
        </dl>
      </article>
    </section>
  );
}

