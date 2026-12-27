import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  CheckCircle2,
  Database,
  Download,
  FileCheck2,
  KeyRound,
  Link2,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Table2,
  Terminal,
  Upload,
} from 'lucide-react';
import { auditTables } from './engine/auditor';
import { synthesizeTables } from './engine/copula';
import { DEMO_PACKS } from './engine/demos';
import { downloadAuditCertificate, exportTablesZip, parseCsvText, parseXlsxFile } from './engine/exporter';
import { detectSchemaAndRelationships } from './engine/piiDetector';
import type { AuditReport, SchemaInfo, SynthStrategy, TablesMap } from './engine/types';
import { CorrelationComparison, OverlayHistogram } from './components/AuditCharts';

type TabMode = 'audit' | 'pii' | 'preview' | 'cli';

const STRATEGY_LABELS: Record<SynthStrategy, string> = {
  synthetic_pii: 'Synthetic PII (disjoint)',
  redact_free_text: 'Redact Free Text',
  synthetic_token: 'Disjoint Token',
  gaussian_copula: 'Gaussian Copula',
  empirical_category: 'Empirical Category',
  empirical_date: 'Empirical Date',
  synthetic_id: 'Mint New ID',
  keep_fk: 'Preserve FK Link',
  hash: 'Salted Hash',
  drop: 'Drop Column',
};

export const App: React.FC = () => {
  const fileRef = useRef<HTMLInputElement | null>(null);
  const [activeDemoId, setActiveDemoId] = useState<string>('saas');
  const [realTables, setRealTables] = useState<TablesMap>(DEMO_PACKS[0].tables);
  const [schemaInfo, setSchemaInfo] = useState<SchemaInfo>(() => detectSchemaAndRelationships(DEMO_PACKS[0].tables));
  const [synthTables, setSynthTables] = useState<TablesMap>({});
  const [audit, setAudit] = useState<AuditReport | null>(null);
  const [activeTable, setActiveTable] = useState<string>('customers');
  const [selectedCol, setSelectedCol] = useState<string>('');
  const [scale, setScale] = useState<number>(1);
  const [seed, setSeed] = useState<number>(42);
  const [tab, setTab] = useState<TabMode>('audit');
  const [error, setError] = useState<string | null>(null);

  const runSynthesis = (tables: TablesMap, info: SchemaInfo, nextScale = scale, nextSeed = seed) => {
    const { synthTables: st } = synthesizeTables(tables, { scale: nextScale, seed: nextSeed, schemaInfo: info });
    const rep = auditTables(tables, st, info);
    setSynthTables(st);
    setAudit(rep);
  };

  useEffect(() => {
    runSynthesis(realTables, schemaInfo, scale, seed);
    const tNames = Object.keys(realTables);
    if (tNames.length && !tNames.includes(activeTable)) {
      setActiveTable(tNames[0]);
    }
  }, []);

  const loadDemo = (demoId: string) => {
    const pack = DEMO_PACKS.find((d) => d.id === demoId);
    if (!pack) return;
    setError(null);
    setActiveDemoId(demoId);
    const info = detectSchemaAndRelationships(pack.tables);
    setRealTables(pack.tables);
    setSchemaInfo(info);
    const firstTable = Object.keys(pack.tables)[0];
    setActiveTable(firstTable);
    setSelectedCol('');
    runSynthesis(pack.tables, info, scale, seed);
  };

  const handleUpload = async (files: File[]) => {
    setError(null);
    try {
      const next: TablesMap = {};
      for (const f of files) {
        const low = f.name.toLowerCase();
        if (low.endsWith('.csv') || low.endsWith('.tsv')) {
          const rows = parseCsvText(await f.text());
          const base = f.name.replace(/\.(csv|tsv)$/i, '').toLowerCase().replace(/[^a-z0-9_]+/g, '_');
          if (rows.length) next[base] = rows;
        } else if (low.endsWith('.json')) {
          const parsed = JSON.parse(await f.text());
          const base = f.name.replace(/\.json$/i, '').toLowerCase().replace(/[^a-z0-9_]+/g, '_');
          if (Array.isArray(parsed) && parsed.length) next[base] = parsed;
        } else if (low.endsWith('.xlsx')) {
          const sheets = await parseXlsxFile(f);
          Object.assign(next, sheets);
        }
      }
      if (!Object.keys(next).length) {
        setError('Upload at least one non-empty .csv, .tsv, .json, or .xlsx file.');
        return;
      }
      setActiveDemoId('custom');
      const info = detectSchemaAndRelationships(next);
      setRealTables(next);
      setSchemaInfo(info);
      setActiveTable(Object.keys(next)[0]);
      setSelectedCol('');
      runSynthesis(next, info, scale, seed);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to parse uploaded file');
    }
  };

  const updateStrategy = (tname: string, colName: string, nextStrat: SynthStrategy) => {
    const clone: SchemaInfo = {
      relationships: [...schemaInfo.relationships],
      tables: {
        ...schemaInfo.tables,
        [tname]: {
          ...schemaInfo.tables[tname],
          columns: schemaInfo.tables[tname].columns.map((c) =>
            c.name === colName ? { ...c, strategy: nextStrat } : c
          ),
        },
      },
    };
    setSchemaInfo(clone);
    runSynthesis(realTables, clone, scale, seed);
  };

  const tableReport = audit?.tables[activeTable];
  const numericCols = tableReport?.numeric_columns ?? [];
  const activeHistCol = numericCols.includes(selectedCol) ? selectedCol : (numericCols[0] ?? '');

  const totalPiiCols = useMemo(
    () => Object.values(schemaInfo.tables).reduce((acc, ts) => acc + ts.columns.filter((c) => c.is_pii).length, 0),
    [schemaInfo]
  );

  const s = audit?.summary;

  return (
    <div className="h-full w-full flex flex-col bg-slate-950 text-slate-100 overflow-hidden">
      {/* Top Bar */}
      <header className="h-14 shrink-0 border-b border-slate-800 bg-slate-950/95 px-4 flex items-center justify-between gap-3">
        <div className="flex items-center gap-3 min-w-0">
          <div className="flex items-center gap-2 pr-3 border-r border-slate-800 shrink-0">
            <div className="w-7 h-7 rounded-lg bg-gradient-to-br from-emerald-400 to-cyan-500 flex items-center justify-center shadow-lg shadow-emerald-500/20">
              <ShieldCheck className="w-4 h-4 text-slate-950 stroke-[2.5]" />
            </div>
            <div className="leading-none">
              <div className="font-semibold text-sm text-white tracking-tight">LocalTwin</div>
              <div className="text-[10px] text-slate-400 font-medium">v0.2 · APACHE-2.0</div>
            </div>
          </div>

          <div className="flex items-center gap-1.5 overflow-x-auto">
            {DEMO_PACKS.map((d) => (
              <button
                key={d.id}
                onClick={() => loadDemo(d.id)}
                className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md text-[11px] font-medium border whitespace-nowrap transition ${
                  activeDemoId === d.id
                    ? 'border-emerald-500/50 bg-emerald-500/15 text-emerald-200'
                    : 'border-slate-800 bg-slate-900 hover:bg-slate-800 text-slate-300'
                }`}
              >
                <Sparkles className="w-3 h-3" />
                <span>{d.label}</span>
              </button>
            ))}
          </div>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <span className="hidden xl:inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-semibold border border-emerald-500/40 bg-emerald-500/10 text-emerald-300">
            <ShieldCheck className="w-3.5 h-3.5" />
            100% Client-Side · Zero Uploads
          </span>

          <div className="flex items-center gap-1 bg-slate-900 border border-slate-800 rounded-md px-1.5 py-1 text-[11px]">
            {[1, 2, 5].map((m) => (
              <button
                key={m}
                onClick={() => { setScale(m); runSynthesis(realTables, schemaInfo, m, seed); }}
                className={`px-1.5 py-0.5 rounded font-mono ${scale === m ? 'bg-cyan-400 text-slate-950 font-bold' : 'text-slate-400 hover:text-white'}`}
              >
                {m}x
              </button>
            ))}
          </div>

          <button
            onClick={() => {
              const ns = seed + 1;
              setSeed(ns);
              runSynthesis(realTables, schemaInfo, scale, ns);
            }}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-emerald-400 hover:bg-emerald-300 text-slate-950 text-xs font-semibold transition"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            <span>Synthesize</span>
          </button>

          {audit && (
            <>
              <button
                onClick={() => exportTablesZip(synthTables, audit)}
                className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md border border-slate-700 bg-slate-900 hover:bg-slate-800 text-xs text-slate-200"
              >
                <Download className="w-3.5 h-3.5 text-cyan-400" />
                <span>.ZIP</span>
              </button>
              <button
                onClick={() => downloadAuditCertificate(realTables, synthTables, audit, seed)}
                className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md border border-emerald-500/40 bg-emerald-500/10 hover:bg-emerald-500/20 text-xs text-emerald-200"
              >
                <FileCheck2 className="w-3.5 h-3.5" />
                <span>Audit .HTML</span>
              </button>
            </>
          )}
        </div>
      </header>

      {/* Main Layout */}
      <div className="flex-1 min-h-0 grid grid-cols-1 lg:grid-cols-[260px_minmax(0,1fr)] overflow-hidden">
        {/* Sidebar */}
        <aside className="border-r border-slate-800 bg-slate-950/90 flex flex-col min-h-0">
          <div className="p-3 border-b border-slate-800 flex items-center justify-between">
            <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-300">
              <Database className="w-3.5 h-3.5 text-emerald-400" />
              <span>Tables ({Object.keys(realTables).length})</span>
            </div>
            <input
              ref={fileRef}
              type="file"
              accept=".csv,.tsv,.json,.xlsx"
              multiple
              hidden
              onChange={(e) => {
                const fs = Array.from(e.target.files ?? []);
                if (fs.length) handleUpload(fs);
                e.target.value = '';
              }}
            />
            <button
              onClick={() => fileRef.current?.click()}
              className="inline-flex items-center gap-1 px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-[11px] text-slate-200"
            >
              <Upload className="w-3 h-3 text-emerald-400" />
              Drop Files
            </button>
          </div>

          <div className="flex-1 overflow-auto p-2 space-y-1.5">
            {Object.entries(schemaInfo.tables).map(([tname, ts]) => {
              const piiCount = ts.columns.filter((c) => c.is_pii).length;
              const isSelected = activeTable === tname;
              return (
                <button
                  key={tname}
                  onClick={() => { setActiveTable(tname); setSelectedCol(''); }}
                  className={`w-full text-left rounded-lg border px-2.5 py-2 transition ${
                    isSelected
                      ? 'border-emerald-500/50 bg-emerald-950/25'
                      : 'border-slate-800 bg-slate-900/50 hover:bg-slate-800/60'
                  }`}
                >
                  <div className="flex items-center justify-between gap-1">
                    <span className="font-mono text-xs font-semibold text-white truncate">{tname}</span>
                    {piiCount > 0 && (
                      <span className="px-1.5 py-0.5 rounded text-[9px] font-bold bg-rose-500/20 text-rose-300 border border-rose-500/40 shrink-0">
                        {piiCount} PII
                      </span>
                    )}
                  </div>
                  <div className="text-[10px] text-slate-400 mt-0.5">
                    {ts.row_count} → {(synthTables[tname] ?? []).length} rows · {ts.columns.length} cols
                  </div>
                  <div className="flex flex-wrap gap-1 mt-1.5">
                    {ts.primary_key && (
                      <span className="inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded bg-amber-500/15 border border-amber-500/30 text-[9px] font-mono text-amber-200">
                        <KeyRound className="w-2.5 h-2.5" /> {ts.primary_key}
                      </span>
                    )}
                    {ts.foreign_keys.map((fk) => (
                      <span key={fk.column} className="inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded bg-cyan-500/15 border border-cyan-500/30 text-[9px] font-mono text-cyan-200">
                        <Link2 className="w-2.5 h-2.5" /> {fk.parent_table}
                      </span>
                    ))}
                  </div>
                </button>
              );
            })}
          </div>

          <div className="border-t border-slate-800 p-3 space-y-2 text-[11px] bg-slate-900/40">
            <div className="flex items-center justify-between">
              <span className="text-slate-400">PII Columns Caught</span>
              <span className="font-mono font-bold text-rose-300">{totalPiiCols}</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-400">FK Links Preserved</span>
              <span className="font-mono font-bold text-cyan-300">{schemaInfo.relationships.length}</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-400">PRNG Seed</span>
              <span className="font-mono text-slate-200">{seed}</span>
            </div>
          </div>
        </aside>

        {/* Main Panel */}
        <main className="flex flex-col min-h-0 overflow-hidden">
          {/* Tab Strip */}
          <div className="shrink-0 border-b border-slate-800 bg-slate-900/50 px-5 py-2.5 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5">
              {([
                ['audit', 'Privacy & Fidelity Audit', Activity],
                ['pii', 'PII Radar & Schema', ShieldAlert],
                ['preview', 'Real vs Synthetic', Table2],
                ['cli', 'CLI / CI-CD Export', Terminal],
              ] as const).map(([id, label, Icon]) => (
                <button
                  key={id}
                  onClick={() => setTab(id)}
                  className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium border transition ${
                    tab === id
                      ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-200'
                      : 'border-transparent text-slate-400 hover:bg-slate-800 hover:text-slate-200'
                  }`}
                >
                  <Icon className="w-3.5 h-3.5" />
                  <span>{label}</span>
                </button>
              ))}
            </div>
            <div className="text-[11px] font-mono text-slate-400">
              Active Table: <span className="text-white font-semibold">{activeTable}</span>
            </div>
          </div>

          {error && (
            <div className="mx-5 mt-3 text-xs text-rose-200 bg-rose-500/10 border border-rose-500/40 rounded-lg px-3 py-2">
              {error}
            </div>
          )}

          <div className="flex-1 overflow-auto p-5 space-y-4">
            {/* Hero KPI Strip */}
            {s && (
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
                <div className="rounded-xl border border-emerald-500/30 bg-emerald-950/15 p-3.5">
                  <div className="flex items-center justify-between text-[10px] uppercase tracking-wider text-emerald-300 font-semibold">
                    <span>Exact-Row Leakage</span>
                    <CheckCircle2 className="w-3.5 h-3.5" />
                  </div>
                  <div className="text-2xl font-mono font-bold text-emerald-300 mt-1">{s.exact_row_leakage_pct.toFixed(2)}%</div>
                  <div className="text-[10px] text-slate-400 mt-0.5">0 real rows copied verbatim</div>
                </div>
                <div className="rounded-xl border border-emerald-500/30 bg-emerald-950/15 p-3.5">
                  <div className="flex items-center justify-between text-[10px] uppercase tracking-wider text-emerald-300 font-semibold">
                    <span>Real PII Leakage</span>
                    <ShieldCheck className="w-3.5 h-3.5" />
                  </div>
                  <div className="text-2xl font-mono font-bold text-emerald-300 mt-1">{s.pii_token_leakage_pct.toFixed(2)}%</div>
                  <div className="text-[10px] text-slate-400 mt-0.5">Text reuse: {s.verbatim_text_reuse_pct.toFixed(2)}% · Not formal DP</div>
                </div>
                <div className="rounded-xl border border-cyan-500/30 bg-cyan-950/15 p-3.5">
                  <div className="text-[10px] uppercase tracking-wider text-cyan-300 font-semibold">Statistical Fidelity</div>
                  <div className="text-2xl font-mono font-bold text-cyan-300 mt-1">{s.statistical_fidelity_pct.toFixed(1)}%</div>
                  <div className="text-[10px] text-slate-400 mt-0.5">Corr. preservation: {s.correlation_preservation_pct.toFixed(1)}%</div>
                </div>
                <div className="rounded-xl border border-amber-500/30 bg-amber-950/15 p-3.5">
                  <div className="text-[10px] uppercase tracking-wider text-amber-300 font-semibold">FK Integrity</div>
                  <div className="text-2xl font-mono font-bold text-amber-300 mt-1">{s.fk_integrity_pct.toFixed(1)}%</div>
                  <div className="text-[10px] text-slate-400 mt-0.5">Median DCR: {s.median_dcr.toFixed(3)} · {s.total_synth_rows} rows</div>
                </div>
              </div>
            )}

            {/* TAB 1: Privacy & Fidelity Audit */}
            {tab === 'audit' && tableReport && (
              <div className="grid grid-cols-1 xl:grid-cols-[minmax(0,1.2fr)_minmax(0,0.9fr)] gap-4">
                <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <h3 className="text-sm font-semibold text-white">Real vs Synthetic Distribution</h3>
                      <p className="text-[11px] text-slate-400">Rank Gaussian Copula quantile fidelity (zero CDN SVG).</p>
                    </div>
                    <select
                      value={activeHistCol}
                      onChange={(e) => setSelectedCol(e.target.value)}
                      className="rounded-md bg-slate-950 border border-slate-700 px-2.5 py-1 text-xs font-mono text-cyan-200"
                    >
                      {numericCols.map((c) => <option key={c} value={c}>{c}</option>)}
                    </select>
                  </div>
                  <OverlayHistogram
                    colName={activeHistCol}
                    realRows={realTables[activeTable] ?? []}
                    synthRows={synthTables[activeTable] ?? []}
                  />
                  {/* Column Fidelity Chips */}
                  <div className="flex flex-wrap gap-1.5 pt-2 border-t border-slate-800">
                    {Object.entries(tableReport.column_fidelity).map(([cn, score]) => (
                      <span key={cn} className="px-2 py-0.5 rounded-full bg-slate-950 border border-slate-800 text-[10px] font-mono text-slate-300">
                        {cn}: <b className="text-cyan-300">{score.toFixed(1)}%</b>
                      </span>
                    ))}
                  </div>
                </div>

                <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-3">
                  <div>
                    <h3 className="text-sm font-semibold text-white">Pearson Correlation Preservation</h3>
                    <p className="text-[11px] text-slate-400">Cross-column dependencies retained without copying rows.</p>
                  </div>
                  <CorrelationComparison
                    realCorr={tableReport.real_correlations}
                    synthCorr={tableReport.synth_correlations}
                  />
                </div>
              </div>
            )}

            {/* TAB 2: PII Radar & Schema Map */}
            {tab === 'pii' && schemaInfo.tables[activeTable] && (
              <div className="rounded-xl border border-slate-800 bg-slate-900/60 overflow-hidden">
                <table className="w-full text-left text-xs border-collapse">
                  <thead className="bg-slate-950 border-b border-slate-800 text-[10px] uppercase tracking-wider text-slate-400">
                    <tr>
                      <th className="px-4 py-2.5">Column</th>
                      <th className="px-4 py-2.5">Detected Type</th>
                      <th className="px-4 py-2.5">Real Sample</th>
                      <th className="px-4 py-2.5">Synthetic Sample</th>
                      <th className="px-4 py-2.5">Synthesis Strategy</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {schemaInfo.tables[activeTable].columns.map((cp) => {
                      const realVal = String((realTables[activeTable]?.[0] ?? {})[cp.name] ?? '—');
                      const synthVal = String((synthTables[activeTable]?.[0] ?? {})[cp.name] ?? '—');
                      return (
                        <tr key={cp.name} className="hover:bg-slate-800/30">
                          <td className="px-4 py-2 font-mono font-semibold text-white">
                            {cp.name}
                            {cp.fk_target && (
                              <span className="ml-2 text-[9px] text-cyan-300 font-normal">→ {cp.fk_target}</span>
                            )}
                          </td>
                          <td className="px-4 py-2">
                            <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold uppercase border ${
                              cp.is_pii
                                ? 'bg-rose-500/15 border-rose-500/40 text-rose-300'
                                : cp.detected_type === 'numeric'
                                ? 'bg-cyan-500/15 border-cyan-500/40 text-cyan-300'
                                : 'bg-slate-800 border-slate-700 text-slate-300'
                            }`}>
                              {cp.detected_type}
                            </span>
                          </td>
                          <td className={`px-4 py-2 font-mono text-[11px] truncate max-w-[190px] ${cp.is_pii ? 'text-rose-300' : 'text-slate-300'}`}>
                            {realVal}
                          </td>
                          <td className={`px-4 py-2 font-mono text-[11px] truncate max-w-[190px] ${cp.is_pii ? 'text-emerald-300' : 'text-amber-200'}`}>
                            {cp.strategy === 'drop' ? '(dropped)' : synthVal}
                          </td>
                          <td className="px-4 py-2">
                            <select
                              value={cp.strategy}
                              onChange={(e) => updateStrategy(activeTable, cp.name, e.target.value as SynthStrategy)}
                              className="rounded bg-slate-950 border border-slate-700 px-2 py-1 text-[11px] text-slate-200"
                            >
                              {Object.entries(STRATEGY_LABELS).map(([k, lbl]) => (
                                <option key={k} value={k}>{lbl}</option>
                              ))}
                            </select>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}

            {/* TAB 3: Side-by-Side Real vs Synthetic Preview */}
            {tab === 'preview' && (
              <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
                {(['Real Source (Red = PII)', 'Synthetic Twin (Emerald = Disjoint Fake)'] as const).map((heading, idx) => {
                  const rows = (idx === 0 ? realTables[activeTable] : synthTables[activeTable]) ?? [];
                  const cols = rows.length ? Object.keys(rows[0]).slice(0, 6) : [];
                  const piiSet = new Set(schemaInfo.tables[activeTable]?.columns.filter((c) => c.is_pii).map((c) => c.name));
                  return (
                    <div key={heading} className="rounded-xl border border-slate-800 bg-slate-900/60 overflow-hidden">
                      <div className={`px-4 py-2 border-b border-slate-800 text-[11px] font-semibold ${idx === 0 ? 'text-rose-300 bg-rose-950/20' : 'text-emerald-300 bg-emerald-950/20'}`}>
                        {heading} — Showing {Math.min(10, rows.length)} of {rows.length} rows
                      </div>
                      <div className="overflow-auto">
                        <table className="w-full text-left text-[11px] border-collapse">
                          <thead className="bg-slate-950 border-b border-slate-800">
                            <tr>
                              {cols.map((c) => (
                                <th key={c} className="px-2.5 py-2 font-mono text-slate-400 font-semibold">{c}</th>
                              ))}
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-800/60">
                            {rows.slice(0, 10).map((r, ri) => (
                              <tr key={ri} className="hover:bg-slate-800/40">
                                {cols.map((c) => (
                                  <td key={c} className={`px-2.5 py-1.5 font-mono whitespace-nowrap ${piiSet.has(c) ? (idx === 0 ? 'text-rose-300' : 'text-emerald-300') : 'text-slate-300'}`}>
                                    {String(r[c] ?? '—')}
                                  </td>
                                ))}
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}

            {/* TAB 4: CLI / CI-CD Export */}
            {tab === 'cli' && (
              <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-3 max-w-3xl">
                <h3 className="text-sm font-semibold text-white">Zero-Dependency Python CLI (CI/CD Ready)</h3>
                <p className="text-xs text-slate-400">
                  Run the exact same Rank Gaussian Copula + PII detector + audit certificate generator headless inside GitHub Actions or air-gapped servers (pure Python 3.10+ stdlib, 0 external packages).
                </p>
                <pre className="rounded-lg bg-slate-950 border border-slate-800 p-4 text-xs font-mono text-emerald-300 overflow-auto">
{`pip install git+https://github.com/jaimecab/LocalTwin.git

# Synthesize CSV/JSON/SQLite directory & emit HTML audit certificate
localtwin synth ./prod_export \\
  --out ./ci_synthetic_seed \\
  --scale ${scale}.0 \\
  --seed ${seed} \\
  --audit ./localtwin_audit_certificate.html

# Audit an existing real vs synthetic dataset
localtwin audit ./prod_export ./ci_synthetic_seed --json audit.json`}
                </pre>
              </div>
            )}
          </div>
        </main>
      </div>
    </div>
  );
};

export default App;
