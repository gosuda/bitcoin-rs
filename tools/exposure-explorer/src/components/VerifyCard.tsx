import type { DatasetDescriptor } from '../types/census';
import { formatInteger, shortHash } from '../lib/format';
import { BITCOIN_RS_LOGO_URL, BITCOIN_RS_REPO_URL } from '../lib/brand';
import { GitHubIcon } from './GitHubIcon';

interface VerifyCardProps {
  dataset: DatasetDescriptor;
}

export function VerifyCard({ dataset }: VerifyCardProps) {
  const { report, reproduceCommand } = dataset;

  return (
    <article className="verify">
      <div>
        <img className="verify-logo" src={BITCOIN_RS_LOGO_URL} alt="" width={56} height={56} />
        <h2>Counted with bitcoin-rs</h2>
        <p>
          bitcoin-rs is an independent Bitcoin full node and embeddable Rust workspace. Its census
          tool produced every figure on this page, anchored to a block and a UTXO set commitment.
          Run it against your own node and compare.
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
  );
}
