import { useEffect, useRef, useState } from 'react';
import type { CensusReport } from '../types/census';
import { triggerDataUrlDownload } from '../lib/export';
import { renderShareCard } from '../lib/shareCard';
import { buildShareText, type ExposureSegment } from '../lib/story';

const LOOPBACK_HOSTNAMES = ['localhost', '127.0.0.1', '[::1]'];

interface ShareSheetProps {
  open: boolean;
  onClose: () => void;
  report: CensusReport;
  segments: readonly ExposureSegment[];
  usdPerBtc: number | null;
}

export function ShareSheet({ open, onClose, report, segments, usdPerBtc }: ShareSheetProps) {
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const [image, setImage] = useState<{ report: CensusReport; url: string | null } | null>(null);
  const [copied, setCopied] = useState(false);
  const currentImage = image?.report === report ? image : null;
  const imageUrl = currentImage?.url;

  const pageUrl = `${window.location.origin}${window.location.pathname}${window.location.search}`;
  const shareText = buildShareText(report);
  const postUrl = `https://x.com/intent/post?${new URLSearchParams({ text: shareText, url: pageUrl }).toString()}`;
  const fileName = `bitcoin-exposure-${report.height}.png`;
  const cardHost = LOOPBACK_HOSTNAMES.includes(window.location.hostname)
    ? ''
    : window.location.host;

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) {
      return;
    }
    if (open && !dialog.open) {
      dialog.showModal();
    } else if (!open && dialog.open) {
      dialog.close();
    }
  }, [open]);

  useEffect(() => {
    if (!open) {
      return;
    }
    let cancelled = false;
    void renderShareCard({ report, segments, usdPerBtc, host: cardHost })
      .then((canvas) => {
        if (!cancelled) {
          setImage({ report, url: canvas.toDataURL('image/png') });
        }
      })
      .catch(() => {
        if (!cancelled) {
          setImage({ report, url: null });
        }
      });
    return () => {
      cancelled = true;
    };
  }, [open, report, segments, usdPerBtc, cardHost]);

  const handleCopyLink = async () => {
    try {
      await navigator.clipboard.writeText(pageUrl);
    } catch {
      return;
    }
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1800);
  };

  return (
    <dialog
      ref={dialogRef}
      className="share-sheet"
      aria-labelledby="share-title"
      onClose={onClose}
      onClick={(event) => {
        if (event.target === dialogRef.current) {
          onClose();
        }
      }}
    >
      <div className="share-body">
        <div className="share-head">
          <h2 id="share-title">Share the map</h2>
          <button type="button" className="share-close" aria-label="Close" onClick={onClose}>
            <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
              <path
                d="m3.5 3.5 9 9m0-9-9 9"
                stroke="currentColor"
                strokeWidth="1.6"
                strokeLinecap="round"
              />
            </svg>
          </button>
        </div>
        <div className="share-preview">
          {imageUrl && <img src={imageUrl} alt={shareText} width={1200} height={675} />}
          {currentImage && !imageUrl && <p role="status">Could not generate the share image.</p>}
        </div>
        <div className="share-link">
          <label htmlFor="share-link-input">Share link</label>
          <input
            id="share-link-input"
            type="text"
            readOnly
            value={pageUrl}
            onFocus={(event) => event.currentTarget.select()}
          />
        </div>
        <div className="share-actions">
          <a className="btn-ink" href={postUrl} target="_blank" rel="noreferrer">
            Post on X
          </a>
          <button
            type="button"
            className="btn-quiet"
            disabled={!imageUrl}
            onClick={() => imageUrl && triggerDataUrlDownload(fileName, imageUrl)}
          >
            Download image
          </button>
          <button type="button" className="btn-quiet" onClick={() => void handleCopyLink()}>
            {copied ? 'Link copied' : 'Copy link'}
          </button>
        </div>
      </div>
    </dialog>
  );
}

