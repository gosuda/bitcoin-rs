import { useCallback, useEffect, useMemo, useState } from 'react';
import type * as echarts from 'echarts';
import { EvidenceAndCoverage } from './components/EvidenceAndCoverage';
import { ExposureTreemap } from './components/ExposureTreemap';
import { GitHubIcon } from './components/GitHubIcon';
import { Hero } from './components/Hero';
import { LegacyComparison } from './components/LegacyComparison';
import { OverviewCards } from './components/OverviewCards';
import { ProvenanceFooter } from './components/ProvenanceFooter';
import { ScriptTypeBreakdown } from './components/ScriptTypeBreakdown';
import { ShareSheet } from './components/ShareSheet';
import { SupplyMap } from './components/SupplyMap';
import { VerifyCard } from './components/VerifyCard';
import { parseOptionalLiveMainnet } from './data/datasets';
import {
  extractShareableSearchParams,
  filterRows,
  parseInitialViewState,
  type FilterState,
} from './lib/aggregate';
import { BITCOIN_RS_LOGO_URL, BITCOIN_RS_REPO_URL, BITCOIN_RS_SITE_URL } from './lib/brand';
import { CensusContractError } from './lib/contract';
import { formatBtcCompact, formatInteger } from './lib/format';
import { buildExposureSegments, rowsForSegment, type SegmentId } from './lib/story';
import type {
  DatasetDescriptor,
  ExposureLevel,
  MetricMode,
  NodeLiveStatus,
  ScriptType,
} from './types/census';

function readNodeLiveStatus(payload: unknown): NodeLiveStatus | null {
  if (typeof payload !== 'object' || payload === null || Array.isArray(payload)) {
    return null;
  }

  const record: Record<string, unknown> = payload as Record<string, unknown>;
  const {
    blocks,
    headers,
    size_on_disk,
    verificationprogress,
    initialblockdownload,
    pruned,
    bestblockhash,
    fetched_at,
    mediantime,
  } = record;

  const isSafeNonNegativeInteger = (value: unknown): value is number =>
    typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
  const isNonEmptyString = (value: unknown): value is string =>
    typeof value === 'string' && value.length > 0;

  if (
    record.network !== 'mainnet' ||
    !isSafeNonNegativeInteger(blocks) ||
    !isSafeNonNegativeInteger(headers) ||
    !isSafeNonNegativeInteger(size_on_disk)
  ) {
    return null;
  }
  if (
    typeof verificationprogress !== 'number' ||
    !Number.isFinite(verificationprogress) ||
    verificationprogress < 0 ||
    verificationprogress > 1
  ) {
    return null;
  }
  if (typeof initialblockdownload !== 'boolean' || typeof pruned !== 'boolean') {
    return null;
  }
  if (!isNonEmptyString(bestblockhash) || !isNonEmptyString(fetched_at)) {
    return null;
  }
  if (
    mediantime !== undefined &&
    (typeof mediantime !== 'number' || !Number.isFinite(mediantime))
  ) {
    return null;
  }

  const status: NodeLiveStatus = {
    network: 'mainnet',
    blocks,
    headers,
    size_on_disk,
    verificationprogress,
    initialblockdownload,
    pruned,
    bestblockhash,
    fetched_at,
    ...(typeof mediantime === 'number' ? { mediantime } : {}),
  };
  return status;
}

export default function App() {
  const initialView = useMemo(
    () => parseInitialViewState(typeof window !== 'undefined' ? window.location.search : ''),
    [],
  );

  const [datasets, setDatasets] = useState<DatasetDescriptor[]>([]);
  const [selectedId, setSelectedId] = useState<string>(() => {
    return initialView.datasetId ?? '';
  });
  const [loading, setLoading] = useState(true);
  const [metric, setMetric] = useState<MetricMode>(initialView.metric);
  const [filter, setFilter] = useState<FilterState>(initialView.filter);
  const [activeSegmentId, setActiveSegmentId] = useState<SegmentId | null>(
    initialView.segmentId ?? null,
  );
  const [loadError, setLoadError] = useState<string | null>(null);
  const [loadIssues, setLoadIssues] = useState<string[]>([]);
  const [liveStatus, setLiveStatus] = useState<NodeLiveStatus | null>(null);
  const [treemapChart, setTreemapChart] = useState<echarts.ECharts | null>(null);
  const [usdPerBtc, setUsdPerBtc] = useState<number | null>(null);
  const [shareOpen, setShareOpen] = useState(false);

  const activeDataset = useMemo(
    () => datasets.find((d) => d.id === selectedId) ?? datasets[0],
    [datasets, selectedId],
  );

  const filteredRows = useMemo(
    () =>
      activeSegmentId
        ? rowsForSegment(activeDataset?.report.rows ?? [], activeSegmentId)
        : filterRows(activeDataset?.report.rows ?? [], filter),
    [activeDataset?.report.rows, activeSegmentId, filter],
  );

  const segments = useMemo(
    () => buildExposureSegments(activeDataset?.report.rows ?? []),
    [activeDataset?.report.rows],
  );

  useEffect(() => {
    let cancelled = false;
    void fetch('https://mempool.space/api/v1/prices')
      .then((res) => (res.ok ? (res.json() as Promise<{ USD?: unknown }>) : null))
      .then((payload) => {
        if (!cancelled && typeof payload?.USD === 'number' && payload.USD > 0) {
          setUsdPerBtc(payload.USD);
        }
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    const query = extractShareableSearchParams(selectedId, metric, filter, activeSegmentId);
    const nextUrl = `${window.location.pathname}?${query}`;
    window.history.replaceState(null, '', nextUrl);
  }, [activeSegmentId, filter, metric, selectedId]);

  useEffect(() => {
    let cancelled = false;

    async function probeLiveDeploymentAssets() {
      try {
        const res = await fetch('/api/node-status.json', { cache: 'no-store' });
        if (res.ok) {
          const payload = await (res.json() as Promise<unknown>);
          const status = readNodeLiveStatus(payload);
          if (!cancelled && status) {
            setLiveStatus(status);
          }
        }
      } catch {}

      try {
        const res = await fetch('/mainnet/census.json', { cache: 'no-store' });
        if (res.ok && res.headers.get('content-type')?.includes('json')) {
          const text = await res.text();
          if (text.trim().length > 0) {
            const mainnetDataset = parseOptionalLiveMainnet(text);
            if (!mainnetDataset) {
              throw new CensusContractError('Only mainnet reports are supported.');
            }
            if (!cancelled) {
              setDatasets((prev) => {
                const withoutOld = prev.filter((d) => d.id !== mainnetDataset.id);
                return [mainnetDataset, ...withoutOld];
              });
              if (!initialView.datasetId) {
                setSelectedId(mainnetDataset.id);
              }
              setLoadError(null);
              setLoadIssues([]);
            }
          }
        }
      } catch (err) {
        if (!cancelled) {
          if (err instanceof CensusContractError) {
            setLoadError(err.message);
            setLoadIssues(err.issues.filter((issue) => issue !== err.message));
          }
        }
      }
    }

    void probeLiveDeploymentAssets().finally(() => {
      if (!cancelled) setLoading(false);
    });
    const timer = window.setInterval(() => {
      void fetch('/api/node-status.json', { cache: 'no-store' })
        .then((r) => (r.ok ? (r.json() as Promise<unknown>) : null))
        .then((payload) => {
          const status = readNodeLiveStatus(payload);
          if (!cancelled && status) {
            setLiveStatus(status);
          }
        })
        .catch(() => undefined);
    }, 30_000);

    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [initialView.datasetId]);

  useEffect(() => {
    const report = activeDataset?.report;
    if (!report || filter.scriptType === 'ALL') {
      return;
    }
    if (report.rows.some((row) => row.output_type === filter.scriptType)) {
      return;
    }
    setActiveSegmentId(null);
    setFilter((prev) =>
      prev.scriptType === filter.scriptType ? { ...prev, scriptType: 'ALL' } : prev,
    );
  }, [activeDataset, filter.scriptType]);

  const handleFilterChange = useCallback((next: FilterState) => {
    setActiveSegmentId(null);
    setFilter(next);
  }, []);

  const handleToggleLevel = useCallback((level: ExposureLevel) => {
    setActiveSegmentId(null);
    setFilter((prev) => ({
      ...prev,
      level: prev.level === level ? 'ALL' : level,
    }));
  }, []);

  const handleSelectScriptType = useCallback((scriptType: ScriptType) => {
    setActiveSegmentId(null);
    setFilter((prev) => ({
      ...prev,
      scriptType: prev.scriptType === scriptType ? 'ALL' : scriptType,
    }));
  }, []);

  const handleSelectDataset = (datasetId: string) => {
    setActiveSegmentId(null);
    setSelectedId(datasetId);
    setFilter({ level: 'ALL', scriptType: 'ALL', source: 'ALL' });
    setLoadError(null);
    setLoadIssues([]);
  };

  const handleViewRows = useCallback((segmentId: SegmentId) => {
    setActiveSegmentId(segmentId);
    setFilter({ level: 'ALL', scriptType: 'ALL', source: 'ALL' });
    document.getElementById('census')?.scrollIntoView({ behavior: 'smooth' });
  }, []);

  const handleOpenShare = useCallback(() => setShareOpen(true), []);
  const handleCloseShare = useCallback(() => setShareOpen(false), []);

  const report = activeDataset?.report;

  return (
    <div className="app-shell">
      <main className="stage">
        <header className="topbar">
          <a className="brand" href="./">
            <img src={BITCOIN_RS_LOGO_URL} alt="" width={32} height={32} />
            bitcoin-rs
            <span className="brand-product">Exposure Map</span>
          </a>
          <div className="report-controls">
            <select
              aria-label="Census dataset"
              value={activeDataset?.id ?? ''}
              disabled={datasets.length === 0}
              onChange={(event) => handleSelectDataset(event.target.value)}
            >
              {datasets.length === 0 && <option value="">Mainnet</option>}
              {datasets.map((dataset) => (
                <option key={dataset.id} value={dataset.id}>
                  {dataset.shortLabel}
                </option>
              ))}
            </select>
            <a
              className="btn-quiet topbar-github"
              href={BITCOIN_RS_REPO_URL}
              target="_blank"
              rel="noreferrer"
            >
              <GitHubIcon />
              Star
            </a>
            {report && (
              <button type="button" className="btn-ink" onClick={handleOpenShare}>
                Share
              </button>
            )}
          </div>
        </header>

        {loadError && (
          <div className="callout callout-error" role="alert">
            <strong>Rejected Census Report:</strong> {loadError}
            {loadIssues.length > 0 && (
              <ul>
                {loadIssues.slice(0, 6).map((issue, index) => (
                  <li key={index}>{issue}</li>
                ))}
              </ul>
            )}
          </div>
        )}
        {activeDataset && report ? (
          <>
            <Hero report={report} usdPerBtc={usdPerBtc} onShare={handleOpenShare} />
            <SupplyMap segments={segments} total={report.total} onViewRows={handleViewRows} />
          </>
        ) : (
          <section className="empty-state empty-report">
            <span className="network-label">Mainnet</span>
            <h1>{loading ? 'Loading report…' : 'No mainnet report available'}</h1>
            <p>
              Waiting for the anchored mainnet census report at <code>/mainnet/census.json</code>.
            </p>
          </section>
        )}
      </main>

      {activeDataset && report && (
        <div className="sheet">
          <VerifyCard dataset={activeDataset} />

          <section id="census" className="census" aria-labelledby="census-title">
            <div className="section-head">
              <h2 id="census-title">The full census</h2>
              <div className="dataset-summary mono">
                <span>{report.network}</span>
                <span>block {formatInteger(BigInt(report.height))}</span>
                <span>{formatInteger(report.total.outputs)} UTXOs</span>
                <span>{formatBtcCompact(report.total.sats)}</span>
                <span>{report.history_complete ? 'full history' : 'partial history'}</span>
              </div>
              {liveStatus && (
                <div className="node-status mono" role="status">
                  <span className="status-dot" />
                  {liveStatus.network} node {liveStatus.blocks.toLocaleString('en-US')} /{' '}
                  {liveStatus.headers.toLocaleString('en-US')} ·{' '}
                  {liveStatus.initialblockdownload ? 'syncing' : 'synced'} ·{' '}
                  {(liveStatus.verificationprogress * 100).toFixed(2)}%
                </div>
              )}
            </div>

            <OverviewCards
              report={report}
              metric={metric}
              activeLevel={filter.level}
              onToggleLevel={handleToggleLevel}
            />

            <ExposureTreemap
              rows={filteredRows}
              allRows={report.rows}
              total={report.total}
              metric={metric}
              filter={filter}
              activeSegmentId={activeSegmentId}
              onMetricChange={setMetric}
              onFilterChange={handleFilterChange}
              onChartReady={setTreemapChart}
            />

            <ScriptTypeBreakdown
              rows={filteredRows}
              total={report.total}
              metric={metric}
              activeScriptType={filter.scriptType}
              onSelectScriptType={handleSelectScriptType}
            />

            <details className="research-details">
              <summary>
                About this data <span>Coverage, methodology &amp; source</span>
              </summary>
              <EvidenceAndCoverage report={report} />
              {report.legacy && <LegacyComparison report={report} />}
              <ProvenanceFooter dataset={activeDataset} treemapChart={treemapChart} />
            </details>
          </section>
        </div>
      )}

      <footer className="site-footer">
        <a className="footer-brand" href={BITCOIN_RS_REPO_URL} target="_blank" rel="noreferrer">
          <img src={BITCOIN_RS_LOGO_URL} alt="" width={22} height={22} />
          bitcoin-rs
        </a>
        <span>Build on Bitcoin. Inside Rust.</span>
        <span className="footer-links">
          <a href={BITCOIN_RS_REPO_URL} target="_blank" rel="noreferrer">
            GitHub
          </a>
          <a href={BITCOIN_RS_SITE_URL} target="_blank" rel="noreferrer">
            Handbook
          </a>
          <a href="https://github.com/gosuda/bitcoin-rs/tree/dev/tools/exposure-census">Source</a>
        </span>
      </footer>

      {report && (
        <ShareSheet
          open={shareOpen}
          onClose={handleCloseShare}
          report={report}
          segments={segments}
          usdPerBtc={usdPerBtc}
        />
      )}
    </div>
  );
}
