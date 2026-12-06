import { useCallback, useEffect, useMemo, useRef, useState, type ChangeEvent } from 'react';
import type * as echarts from 'echarts';
import { EvidenceAndCoverage } from './components/EvidenceAndCoverage';
import { ExposureTreemap } from './components/ExposureTreemap';
import { LegacyComparison } from './components/LegacyComparison';
import { OverviewCards } from './components/OverviewCards';
import { ProvenanceFooter } from './components/ProvenanceFooter';
import { ScriptTypeBreakdown } from './components/ScriptTypeBreakdown';
import { BUILTIN_DATASETS, parseOptionalLiveMainnet } from './data/datasets';
import {
  extractShareableSearchParams,
  filterRows,
  parseInitialViewState,
  type FilterState,
} from './lib/aggregate';
import { CensusContractError, parseCensusJsonText } from './lib/contract';
import { formatBtcCompact, formatInteger } from './lib/format';
import type {
  DatasetDescriptor,
  ExposureLevel,
  MetricMode,
  NodeLiveStatus,
  ScriptType,
} from './types/census';

export default function App() {
  const initialView = useMemo(
    () => parseInitialViewState(typeof window !== 'undefined' ? window.location.search : ''),
    [],
  );

  const [datasets, setDatasets] = useState<DatasetDescriptor[]>(BUILTIN_DATASETS);
  const [selectedId, setSelectedId] = useState<string>(() => {
    if (
      initialView.datasetId &&
      BUILTIN_DATASETS.some((d) => d.id === initialView.datasetId)
    ) {
      return initialView.datasetId;
    }
    return BUILTIN_DATASETS[0].id;
  });
  const [metric, setMetric] = useState<MetricMode>(initialView.metric);
  const [filter, setFilter] = useState<FilterState>(initialView.filter);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [uploadIssues, setUploadIssues] = useState<string[]>([]);
  const [liveStatus, setLiveStatus] = useState<NodeLiveStatus | null>(null);
  const [treemapChart, setTreemapChart] = useState<echarts.ECharts | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const activeDataset = useMemo(
    () => datasets.find((d) => d.id === selectedId) ?? datasets[0],
    [datasets, selectedId],
  );

  const filteredRows = useMemo(
    () => filterRows(activeDataset.report.rows, filter),
    [activeDataset.report.rows, filter],
  );

  useEffect(() => {
    const query = extractShareableSearchParams(selectedId, metric, filter);
    const nextUrl = `${window.location.pathname}?${query}`;
    window.history.replaceState(null, '', nextUrl);
  }, [filter, metric, selectedId]);

  useEffect(() => {
    let cancelled = false;

    async function probeLiveDeploymentAssets() {
      try {
        const res = await fetch('/api/node-status.json', { cache: 'no-store' });
        if (res.ok) {
          const payload = (await res.json()) as NodeLiveStatus;
          if (!cancelled && typeof payload?.blocks === 'number') {
            setLiveStatus(payload);
          }
        }
      } catch {
        // Static builds without a companion node status endpoint ignore this silently.
      }

      try {
        const res = await fetch('/mainnet/census.json', { cache: 'no-store' });
        if (res.ok) {
          const text = await res.text();
          const mainnetDataset = parseOptionalLiveMainnet(text);
          if (!cancelled && mainnetDataset) {
            setDatasets((prev) => {
              const withoutOld = prev.filter((d) => d.id !== mainnetDataset.id);
              return [mainnetDataset, ...withoutOld];
            });
            if (!initialView.datasetId) {
              setSelectedId(mainnetDataset.id);
            }
          }
        }
      } catch {
        // Optional local mainnet dataset not mounted in pure static mode.
      }
    }

    void probeLiveDeploymentAssets();
    const timer = window.setInterval(() => {
      void fetch('/api/node-status.json', { cache: 'no-store' })
        .then((r) => (r.ok ? (r.json() as Promise<NodeLiveStatus>) : null))
        .then((payload) => {
          if (!cancelled && payload && typeof payload.blocks === 'number') {
            setLiveStatus(payload);
          }
        })
        .catch(() => undefined);
    }, 30_000);

    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [initialView.datasetId]);

  const handleToggleLevel = useCallback((level: ExposureLevel) => {
    setFilter((prev) => ({
      ...prev,
      level: prev.level === level ? 'ALL' : level,
    }));
  }, []);

  const handleSelectScriptType = useCallback((scriptType: ScriptType) => {
    setFilter((prev) => ({
      ...prev,
      scriptType: prev.scriptType === scriptType ? 'ALL' : scriptType,
    }));
  }, []);

  const handleSelectDataset = (datasetId: string) => {
    setSelectedId(datasetId);
    setFilter({ level: 'ALL', scriptType: 'ALL', source: 'ALL' });
    setUploadError(null);
    setUploadIssues([]);
  };

  const handleFileChange = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (!file) {
      return;
    }
    try {
      const text = await file.text();
      const { report, rawJson } = parseCensusJsonText(text);
      const id = `upload-${file.name.replace(/[^a-zA-Z0-9_-]+/g, '-')}`;
      const descriptor: DatasetDescriptor = {
        id,
        label: `Uploaded: ${file.name}`,
        shortLabel: file.name,
        provenanceKind: 'user_upload',
        provenanceBadge: 'USER UPLOAD',
        description: `User-selected report (${report.network} height ${report.height}) validated at the boundary.`,
        reproduceCommand: `exposure-census --network ${report.network} --height ${report.height} --block-hash ${report.block_hash}`,
        report,
        rawJson,
      };
      setDatasets((prev) => [descriptor, ...prev.filter((d) => d.id !== id)]);
      setSelectedId(id);
      setFilter({ level: 'ALL', scriptType: 'ALL', source: 'ALL' });
      setUploadError(null);
      setUploadIssues([]);
    } catch (err) {
      if (err instanceof CensusContractError) {
        setUploadError(err.message);
        setUploadIssues(err.issues);
      } else {
        setUploadError(err instanceof Error ? err.message : String(err));
        setUploadIssues([]);
      }
    } finally {
      if (fileInputRef.current) {
        fileInputRef.current.value = '';
      }
    }
  };

  const report = activeDataset.report;

  return (
    <div className="app-shell">
      <header className="hero">
        <div className="hero-top">
          <div>
            <p className="eyebrow">bitcoin-rs · BIP 362 v0.8.0 UTXO Research Interface</p>
            <h1>Bitcoin Exposure Map</h1>
            <p className="subtitle">
              Visualizing anchored public-key exposure across the UTXO set without reimplementing BIP 362 classification outside Rust.
            </p>
          </div>
          <span className={`provenance-chip chip-${activeDataset.provenanceKind}`}>
            {activeDataset.provenanceBadge}
          </span>
        </div>

        {liveStatus && (
          <div className="node-banner" role="status">
            <div>
              <strong>Isolated Local Mainnet Node:</strong>{' '}
              <span className="mono">
                {liveStatus.network} · height {liveStatus.blocks.toLocaleString('en-US')} /{' '}
                {liveStatus.headers.toLocaleString('en-US')}
              </span>{' '}
              ({(liveStatus.verificationprogress * 100).toFixed(2)}%
              {liveStatus.initialblockdownload ? ' · IBD' : ' · Synced'}
              {liveStatus.pruned ? ' · Pruned' : ' · Archival'})
            </div>
            <div className="mono muted-inline">
              tip {liveStatus.bestblockhash.slice(0, 14)}...
            </div>
          </div>
        )}

        <div className="dataset-toolbar">
          <div className="dataset-tabs" role="tablist" aria-label="Census datasets">
            {datasets.map((ds) => (
              <button
                key={ds.id}
                type="button"
                role="tab"
                aria-selected={ds.id === activeDataset.id}
                className={`tab-btn ${ds.id === activeDataset.id ? 'active' : ''}`}
                onClick={() => handleSelectDataset(ds.id)}
              >
                <span>{ds.shortLabel}</span>
                <span className={`provenance-chip chip-${ds.provenanceKind}`}>
                  {ds.provenanceKind === 'independent_mainnet'
                    ? 'MAINNET'
                    : ds.provenanceKind === 'user_upload'
                      ? 'UPLOAD'
                      : ds.provenanceKind.toUpperCase()}
                </span>
              </button>
            ))}
          </div>

          <div className="upload-controls">
            <input
              ref={fileInputRef}
              type="file"
              accept=".json,application/json"
              aria-label="Load exposure-census JSON file"
              onChange={(e) => {
                void handleFileChange(e);
              }}
            />
          </div>
        </div>

        <p className="muted">
          <strong>{activeDataset.label}:</strong> {activeDataset.description} (
          <span className="mono">
            {formatInteger(report.total.outputs)} UTXOs ·{' '}
            {formatBtcCompact(report.total.sats)}
          </span>
          )
        </p>

        {uploadError && (
          <div className="callout callout-error" role="alert">
            <strong>Rejected Census Report:</strong> {uploadError}
            {uploadIssues.length > 0 && (
              <ul className="plain-list">
                {uploadIssues.slice(0, 6).map((issue, i) => (
                  <li key={i}>{issue}</li>
                ))}
              </ul>
            )}
          </div>
        )}
      </header>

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
        onMetricChange={setMetric}
        onFilterChange={setFilter}
        onChartReady={setTreemapChart}
      />

      <ScriptTypeBreakdown
        rows={filteredRows}
        total={report.total}
        metric={metric}
        activeScriptType={filter.scriptType}
        onSelectScriptType={handleSelectScriptType}
      />

      <EvidenceAndCoverage report={report} />

      <LegacyComparison report={report} />

      <ProvenanceFooter dataset={activeDataset} treemapChart={treemapChart} />
    </div>
  );
}
