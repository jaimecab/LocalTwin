import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Database,
  Download,
  FileCheck2,
  KeyRound,
  Link2,
  Lock,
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
import type { AuditReport, PrivacyMode, SchemaInfo, SynthStrategy, TablesMap } from './engine/types';
import { CorrelationComparison, OverlayHistogram } from './components/AuditCharts';

type TabMode = 'audit' | 'pii' | 'preview' | 'cli';

const STRATEGY_LABELS: Record<SynthStrategy, string> = {
  synthetic_pii: 'Synthetic PII (disjoint)',
  pseudonym_category: '1:1 Pseudonym (freq-safe)',
  redact_free_text: 'Redact Free Text',
  synthetic_token: 'Disjoint Token',
  gaussian_copula: 'Gaussian Copula',
  empirical_category: 'Verbatim Category (approved)',
  empirical_date: 'Empirical Date',
  synthetic_id: 'Mint New ID',
  keep_fk: 'Preserve FK Link',
  hash: 'Salted Hash',
  drop: 'Drop Column',
};

export const App: React.FC = () => {
  const fileRef = useRef<HTMLInputElement | null>(null);
  const [activeDemoId, setActiveDemoId] = useState<string>('saas');
  const [privacyMode, setPrivacyMode] = useState<PrivacyMode>('strict');
  const [allowVerbatimCols, setAllowVerbatimCols] = useState<string[]>([]);
  const [realTables, setRealTables] = useState<TablesMap>(DEMO_PACKS[0].tables);
  const [schemaInfo, setSchemaInfo] = useState<SchemaInfo>(() =>
    detectSchemaAndRelationships(DEMO_PACKS[0].tables, { privacyMode: 'strict' })
  );
  const [synthTables, setSynthTables] = useState<TablesMap>({});
  const [audit, setAudit] = useState<AuditReport | null>(null);
  const [activeTable, setActiveTable] = useState<string>('customers');
  const [selectedCol, setSelectedCol] = useState<string>('');
  const [scale, setScale] = useState<number>(1);
  const [seed, setSeed] = useState<number>(42);
  const [tab, setTab] = useState<TabMode>('audit');
  const [error, setError] = useState<string | null>(null);

  const runSynthesis = (
    tables: TablesMap,
    info: SchemaInfo,
    nextScale = scale,
    nextSeed = seed,
    allowList = allowVerbatimCols
  ) => {
    const { synthTables: st } = synthesizeTables(tables, {
      scale: nextScale,
      seed: nextSeed,
      schemaInfo: info,
      privacyMode: info.privacy_mode ?? privacyMode,
      allowVerbatimColumns: allowList,
    });
    const rep = auditTables(tables, st, info, { allowVerbatimColumns: allowList });
    setSynthTables(st);
    setAudit(rep);
  };

  useEffect(() => {
    runSynthesis(realTables, schemaInfo, scale, seed, allowVerbatimCols);
    const tNames = Object.keys(realTables);
    if (tNames.length && !tNames.includes(activeTable)) {
      setActiveTable(tNames[0]);
    }
  }, []);

  const switchPrivacyMode = (nextMode: PrivacyMode) => {
    setPrivacyMode(nextMode);
    const info = detectSchemaAndRelationships(realTables, {
      privacyMode: nextMode,
      allowVerbatimColumns: allowVerbatimCols,
    });
    setSchemaInfo(info);
    runSynthesis(realTables, info, scale, seed, allowVerbatimCols);
  };

  const toggleApproveVerbatim = (tname: string, colName: string) => {
    const key = `${tname}.${colName}`.toLowerCase();
    const exists = allowVerbatimCols.includes(key);
    const nextAllow = exists ? allowVerbatimCols.filter((x) => x !== key) : [...allowVerbatimCols, key];
    setAllowVerbatimCols(nextAllow);
    const info = detectSchemaAndRelationships(realTables, {
      privacyMode,
      allowVerbatimColumns: nextAllow,
    });
    setSchemaInfo(info);
    runSynthesis(realTables, info, scale, seed, nextAllow);
  };

  const loadDemo = (demoId: string) => {
    const pack = DEMO_PACKS.find((d) => d.id === demoId);
    if (!pack) return;
    setError(null);
    setActiveDemoId(demoId);
    setAllowVerbatimCols([]);
    const info = detectSchemaAndRelationships(pack.tables, { privacyMode });
    setRealTables(pack.tables);
    setSchemaInfo(info);
    setActiveTable(Object.keys(pack.tables)[0]);
    setSelectedCol('');
    runSynthesis(pack.tables, info, scale, seed, []);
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
      setAllowVerbatimCols([]);
      const info = detectSchemaAndRelationships(next, { privacyMode });
      setRealTables(next);
      setSchemaInfo(info);
      setActiveTable(Object.keys(next)[0]);
      setSelectedCol('');
      runSynthesis(next, info, scale, seed, []);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to parse uploaded file');
    }
  };

  const updateStrategy = (tname: string, colName: string, nextStrat: SynthStrategy) => {
    const key = `${tname}.${colName}`.toLowerCase();
    const nextAllow =
      nextStrat === 'empirical_category'
        ? [...new Set([...allowVerbatimCols, key])]
        : allowVerbatimCols.filter((x) => x !== key);
    setAllowVerbatimCols(nextAllow);

    const clone: SchemaInfo = {
      ...schemaInfo,
      allow_verbatim_columns: nextAllow,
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
    runSynthesis(realTables, clone, scale, seed, nextAllow);
  };

  const tableReport = audit?.tables[activeTable];
  const numericCols = tableReport?.numeric_columns ?? [];
  const activeHistCol = numericCols.includes(selectedCol) ? selectedCol : (numericCols[0] ?? '');

  const totalPiiCols = useMemo(
    () => Object.values(schemaInfo.tables).reduce((acc, ts) => acc + ts.columns.filter((c) => c.is_pii).length, 0),
    [schemaInfo]
  );

  const reviewColsCount = useMemo(
    () => Object.values(schemaInfo.tables).reduce((acc, ts) => acc + ts.columns.filter((c) => c.needs_review).length, 0),
    [schemaInfo]
  );

  const s = audit?.summary;

  return (
    <div className="min-h-screen w-full flex flex-col bg-[#080d0c] text-slate-100">
      {/* Audit Instrument Header */}
      <header className="shrink-0 border-b border-slate-800 bg-[#0c1412] px-4 py-2.5 flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex flex-wrap items-center gap-3 min-w-0">
          <div className="flex items-center gap-2 pr-3 border-r border-slate-800 shrink-0">
            <div className="w-8 h-8 rounded border border-emerald-400/50 bg-emerald-400/10 flex items-center justify-center">
              <ShieldCheck className="w-4 h-4 text-emerald-300 stroke-[2.2]" />
            </div>
            <div className="leading-none">
              <div className="font-mono font-bold text-sm text-white tracking-tight">LOCAL<span className="text-emerald-400">TWIN</span></div>
              <div className="text-[10px] text-slate-400 font-mono">v0.3.0 · APACHE-2.0</div>
            </div>
          </div>

          <div className="flex items-center gap-1.5 overflow-x-auto">
            {DEMO_PACKS.map((d) => (
              <button
                key={d.id}
                type="button"
                onClick={() => loadDemo(d.id)}
                className={`inline-flex items-center gap-1 px-2 py-1 rounded text-[11px] font-medium border whitespace-nowrap transition ${
                  activeDemoId === d.id
                    ? 'border-emerald-500/60 bg-emerald-500/15 text-emerald-200'
                    : 'border-slate-800 bg-slate-950 hover:border-slate-600 text-slate-300'
                }`}
              >
                <Sparkles className="w-3 h-3" />
                <span>{d.label}</span>
              </button>
            ))}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 min-w-0">
          {/* Strict / Balanced Privacy Mode */}
          <div className="flex items-center rounded border border-slate-700 bg-slate-950 p-0.5 font-mono text-[10.5px]" role="group" aria-label="Privacy policy mode">
            <button
              type="button"
              aria-pressed={privacyMode === 'strict'}
              onClick={() => switchPrivacyMode('strict')}
              className={`flex items-center gap-1 px-2 py-1 rounded-sm ${privacyMode === 'strict' ? 'bg-emerald-500/20 text-emerald-300 font-bold' : 'text-slate-400 hover:text-white'}`}
            >
              <Lock className="w-3 h-3" /> Strict
            </button>
            <button
              type="button"
              aria-pressed={privacyMode === 'balanced'}
              onClick={() => switchPrivacyMode('balanced')}
              className={`px-2 py-1 rounded-sm ${privacyMode === 'balanced' ? 'bg-amber-500/20 text-amber-300 font-bold' : 'text-slate-400 hover:text-white'}`}
            >
              Balanced
            </button>
          </div>

          <div className="flex items-center gap-1 bg-slate-950 border border-slate-800 rounded px-1 py-0.5 font-mono text-[10.5px]">
            {[1, 2, 5].map((m) => (
              <button
                key={m}
                type="button"
                onClick={() => { setScale(m); runSynthesis(realTables, schemaInfo, m, seed); }}
                className={`px-1.5 py-0.5 rounded-sm ${scale === m ? 'bg-cyan-400 text-slate-950 font-bold' : 'text-slate-400 hover:text-white'}`}
              >
                {m}x
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={() => {
              const ns = seed + 1;
              setSeed(ns);
              runSynthesis(realTables, schemaInfo, scale, ns);
            }}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded bg-emerald-400 hover:bg-emerald-300 text-slate-950 font-mono text-[11px] font-bold transition"
          >
            <RefreshCw className="w-3 h-3" />
            <span>Re-seed</span>
          </button>

          {audit && (
            <>
              <button
                type="button"
                onClick={() => exportTablesZip(synthTables, audit)}
                className="inline-flex items-center gap-1 px-2 py-1.5 rounded border border-slate-700 bg-slate-900 hover:bg-slate-800 font-mono text-[11px] text-slate-200"
              >
                <Download className="w-3 h-3 text-cyan-400" />
                <span>.ZIP</span>
              </button>
              <button
                type="button"
                onClick={() => downloadAuditCertificate(realTables, synthTables, audit, seed)}
                className="inline-flex items-center gap-1 px-2 py-1.5 rounded border border-emerald-500/40 bg-emerald-500/10 hover:bg-emerald-500/20 font-mono text-[11px] text-emerald-200"
              >
                <FileCheck2 className="w-3 h-3" />
                <span>Cert .HTML</span>
              </button>
            </>
          )}
        </div>
      </header>

      {/* Main Layout */}
      <div className="flex-1 min-h-0 grid grid-cols-1 lg:grid-cols-[248px_minmax(0,1fr)]">
        {/* Sidebar */}
        <aside className="border-b lg:border-b-0 lg:border-r border-slate-800 bg-[#0b1210] flex flex-col">
          <div className="p-3 border-b border-slate-800 flex items-center justify-between">
            <div className="flex items-center gap-1.5 font-mono text-[11px] font-bold uppercase tracking-wider text-slate-300">
              <Database className="w-3.5 h-3.5 text-emerald-400" />
              <span>Tables ({Object.keys(realTables).length})</span>
            </div>
            <input
              ref={fileRef}
              type="file"
              accept=".csv,.tsv,.json,.xlsx"
              multiple
              aria-label="Upload CSV, TSV, JSON, or XLSX files"
              hidden
              onChange={(e) => {
                const fs = Array.from(e.target.files ?? []);
                if (fs.length) void handleUpload(fs);
                e.target.value = '';
              }}
            />
            <button
              type="button"
              onClick={() => fileRef.current?.click()}
              className="inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-700 bg-slate-900 hover:bg-slate-800 font-mono text-[10.5px] text-slate-200"
            >
              <Upload className="w-3 h-3 text-emerald-400" />
              Drop Files
            </button>
          </div>

          <div className="flex-1 overflow-auto p-2 space-y-1.5">
            {Object.entries(schemaInfo.tables).map(([tname, ts]) => {
              const piiCount = ts.columns.filter((c) => c.is_pii).length;
              const revCount = ts.columns.filter((c) => c.needs_review).length;
              const isSelected = activeTable === tname;
              return (
                <button
                  key={tname}
                  type="button"
                  onClick={() => { setActiveTable(tname); setSelectedCol(''); }}
                  className={`w-full text-left rounded border px-2.5 py-2 transition ${
                    isSelected
                      ? 'border-emerald-500/60 bg-emerald-950/30'
                      : 'border-slate-800 bg-slate-950 hover:border-slate-700'
                  }`}
                >
                  <div className="flex items-center justify-between gap-1">
                    <span className="font-mono text-xs font-semibold text-white truncate">{tname}</span>
                    <div className="flex items-center gap-1 shrink-0">
                      {piiCount > 0 && (
                        <span className="px-1 py-0.5 rounded text-[9px] font-mono font-bold bg-rose-500/20 text-rose-300 border border-rose-500/40">
                          {piiCount} PII
                        </span>
                      )}
                      {revCount > 0 && (
                        <span className="px-1 py-0.5 rounded text-[9px] font-mono font-bold bg-amber-500/20 text-amber-300 border border-amber-500/40">
                          {revCount} REV
                        </span>
                      )}
                    </div>
                  </div>
                  <div className="font-mono text-[10px] text-slate-400 mt-0.5">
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

          <div className="border-t border-slate-800 p-3 space-y-1.5 font-mono text-[10.5px] bg-slate-950/60">
            <div className="flex items-center justify-between">
              <span className="text-slate-400">PII / Suspected Names</span>
              <span className="font-bold text-rose-300">{totalPiiCols}</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-400">Flagged for Review</span>
              <span className="font-bold text-amber-300">{reviewColsCount}</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-400">FK Links Preserved</span>
              <span className="font-bold text-cyan-300">{schemaInfo.relationships.length}</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-400">PRNG Seed</span>
              <span className="text-slate-200">{seed}</span>
            </div>
          </div>
        </aside>

        {/* Main Panel */}
        <main className="flex flex-col min-w-0">
          <div className="shrink-0 border-b border-slate-800 bg-[#0c1412] px-4 py-2 flex flex-wrap items-center justify-between gap-2 overflow-x-auto">
            <div className="flex items-center gap-1" role="tablist" aria-label="LocalTwin views">
              {([
                ['audit', 'Privacy Audit', Activity],
                ['pii', `Review & Schema (${reviewColsCount} rev)`, ShieldAlert],
                ['preview', 'Real vs Synth Diff', Table2],
                ['cli', 'Python CLI', Terminal],
              ] as const).map(([id, label, Icon]) => (
                <button
                  key={id}
                  type="button"
                  role="tab"
                  aria-selected={tab === id}
                  onClick={() => setTab(id)}
                  className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded font-mono text-[11px] font-semibold border whitespace-nowrap transition ${
                    tab === id
                      ? 'bg-emerald-500/15 border-emerald-500/50 text-emerald-200'
                      : 'border-transparent text-slate-400 hover:bg-slate-900 hover:text-slate-200'
                  }`}
                >
                  <Icon className="w-3.5 h-3.5" />
                  <span>{label}</span>
                </button>
              ))}
            </div>
            <div className="font-mono text-[10.5px] text-slate-400">
              Table: <span className="text-white font-semibold">{activeTable}</span> · CSV: BOM / `;` / `,` / `\t`
            </div>
          </div>

          {error && (
            <div role="alert" className="mx-4 mt-3 font-mono text-xs text-rose-200 bg-rose-500/10 border border-rose-500/40 rounded px-3 py-2">
              {error}
            </div>
          )}

          <div className="flex-1 overflow-auto p-4 space-y-4">
            {/* Hero KPI Strip */}
            {s && (
              <div className="grid grid-cols-2 xl:grid-cols-4 gap-2.5">
                <div className={`rounded border p-3 ${s.pass_privacy ? 'border-emerald-500/40 bg-emerald-950/20' : 'border-rose-500/50 bg-rose-950/20'}`}>
                  <div className={`flex items-center justify-between font-mono text-[10px] uppercase tracking-wider font-semibold ${s.pass_privacy ? 'text-emerald-300' : 'text-rose-300'}`}>
                    <span>Privacy Gate</span>
                    {s.pass_privacy ? <CheckCircle2 className="w-3.5 h-3.5" /> : <AlertTriangle className="w-3.5 h-3.5" />}
                  </div>
                  <div className={`text-xl font-mono font-bold mt-1 ${s.pass_privacy ? 'text-emerald-300' : 'text-rose-300'}`}>
                    {s.pass_privacy ? 'PASS (0%)' : 'REVIEW FAIL'}
                  </div>
                  <div className="text-[10px] font-mono text-slate-400 mt-0.5">
                    Heuristic only · Not formal DP
                  </div>
                </div>
                <div className="rounded border border-slate-800 bg-[#0c1412] p-3">
                  <div className="flex items-center justify-between font-mono text-[10px] uppercase tracking-wider text-slate-400 font-semibold">
                    <span>PII / Entity Reuse</span>
                    <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
                  </div>
                  <div className={`text-xl font-mono font-bold mt-1 ${s.pii_token_leakage_pct > 0 || s.suspected_entity_reuse_pct > 0 ? 'text-rose-400' : 'text-emerald-300'}`}>
                    {s.pii_token_leakage_pct.toFixed(2)}%
                  </div>
                  <div className="text-[10px] font-mono text-slate-400 mt-0.5">
                    Entity: {s.suspected_entity_reuse_pct.toFixed(1)}% · Text: {s.verbatim_text_reuse_pct.toFixed(1)}%
                  </div>
                </div>
                <div className="rounded border border-slate-800 bg-[#0c1412] p-3">
                  <div className="font-mono text-[10px] uppercase tracking-wider text-cyan-300 font-semibold">Statistical Fidelity</div>
                  <div className="text-xl font-mono font-bold text-cyan-300 mt-1">{s.statistical_fidelity_pct.toFixed(1)}%</div>
                  <div className="text-[10px] font-mono text-slate-400 mt-0.5">Corr: {s.correlation_preservation_pct.toFixed(1)}%</div>
                </div>
                <div className="rounded border border-slate-800 bg-[#0c1412] p-3">
                  <div className="font-mono text-[10px] uppercase tracking-wider text-amber-300 font-semibold">FK Integrity</div>
                  <div className="text-xl font-mono font-bold text-amber-300 mt-1">{s.fk_integrity_pct.toFixed(1)}%</div>
                  <div className="text-[10px] font-mono text-slate-400 mt-0.5">DCR: {s.median_dcr.toFixed(3)} · {s.total_synth_rows} rows</div>
                </div>
              </div>
            )}

            {/* Honest Warnings Banner */}
            {s && s.warnings.length > 0 && (
              <div className="rounded border border-amber-500/40 bg-amber-500/10 px-3.5 py-2.5 text-[11px] text-amber-100">
                <div className="font-mono text-[10px] font-bold uppercase tracking-wider text-amber-300 mb-1">
                  Conservative Classification Warnings ({s.warnings.length})
                </div>
                <ul className="list-disc pl-4 space-y-0.5">
                  {s.warnings.slice(0, 4).map((w, i) => <li key={i}>{w}</li>)}
                </ul>
              </div>
            )}

            {/* TAB 1: Audit */}
            {tab === 'audit' && tableReport && (
              <div className="grid grid-cols-1 xl:grid-cols-[minmax(0,1.2fr)_minmax(0,0.9fr)] gap-3">
                <div className="rounded border border-slate-800 bg-[#0c1412] p-4 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <h3 className="font-mono text-xs font-bold uppercase tracking-wider text-white">Real vs Synthetic Distribution</h3>
                      <p className="text-[11px] text-slate-400">Rank Gaussian Copula quantile fidelity (zero CDN SVG).</p>
                    </div>
                    <select
                      aria-label="Select numeric column for histogram"
                      value={activeHistCol}
                      onChange={(e) => setSelectedCol(e.target.value)}
                      className="rounded bg-slate-950 border border-slate-700 px-2.5 py-1 text-xs font-mono text-cyan-200"
                    >
                      {numericCols.map((c) => <option key={c} value={c}>{c}</option>)}
                    </select>
                  </div>
                  <OverlayHistogram
                    colName={activeHistCol}
                    realRows={realTables[activeTable] ?? []}
                    synthRows={synthTables[activeTable] ?? []}
                  />
                  <div className="flex flex-wrap gap-1.5 pt-2 border-t border-slate-800">
                    {Object.entries(tableReport.column_fidelity).map(([cn, score]) => (
                      <span key={cn} className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-[10px] font-mono text-slate-300">
                        {cn}: <b className="text-cyan-300">{score.toFixed(1)}%</b>
                      </span>
                    ))}
                  </div>
                </div>

                <div className="rounded border border-slate-800 bg-[#0c1412] p-4 space-y-3">
                  <div>
                    <h3 className="font-mono text-xs font-bold uppercase tracking-wider text-white">Pearson Correlation Preservation</h3>
                    <p className="text-[11px] text-slate-400">Cross-column dependencies retained without copying rows.</p>
                  </div>
                  <CorrelationComparison
                    realCorr={tableReport.real_correlations}
                    synthCorr={tableReport.synth_correlations}
                  />
                </div>
              </div>
            )}

            {/* TAB 2: Interactive Privacy Classification & Review Workbench */}
            {tab === 'pii' && schemaInfo.tables[activeTable] && (
              <div className="rounded border border-slate-800 bg-[#0c1412] overflow-x-auto">
                <table className="w-full text-left text-xs border-collapse">
                  <thead className="bg-slate-950 border-b border-slate-800 font-mono text-[10px] uppercase tracking-wider text-slate-400">
                    <tr>
                      <th className="px-3 py-2.5">Column &amp; Reason</th>
                      <th className="px-3 py-2.5">Tier</th>
                      <th className="px-3 py-2.5">Real → Synth</th>
                      <th className="px-3 py-2.5">Strategy</th>
                      <th className="px-3 py-2.5 text-right">Review</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {schemaInfo.tables[activeTable].columns.map((cp) => {
                      const realVal = String((realTables[activeTable]?.[0] ?? {})[cp.name] ?? '—');
                      const synthVal = String((synthTables[activeTable]?.[0] ?? {})[cp.name] ?? '—');
                      const colKey = `${activeTable}.${cp.name}`.toLowerCase();
                      const isApproved = allowVerbatimCols.includes(colKey);
                      const isFlagged = Boolean(cp.needs_review);
                      return (
                        <tr key={cp.name} className="hover:bg-slate-900/50">
                          <td className="px-3 py-2 max-w-[260px]">
                            <div className="font-mono font-semibold text-white">
                              {cp.name}
                              {cp.fk_target && (
                                <span className="ml-1.5 text-[9.5px] text-cyan-300 font-normal">→ {cp.fk_target}</span>
                              )}
                            </div>
                            {cp.review_reason && (
                              <div className="text-[10px] text-amber-200/80 mt-0.5 leading-snug">{cp.review_reason}</div>
                            )}
                          </td>
                          <td className="px-3 py-2 whitespace-nowrap">
                            <span className={`px-1.5 py-0.5 rounded font-mono text-[9.5px] font-bold uppercase border ${
                              cp.is_pii
                                ? 'bg-rose-500/15 border-rose-500/40 text-rose-300'
                                : isFlagged
                                ? 'bg-amber-500/15 border-amber-500/40 text-amber-300'
                                : cp.detected_type === 'numeric'
                                ? 'bg-cyan-500/15 border-cyan-500/40 text-cyan-300'
                                : 'bg-slate-900 border-slate-700 text-slate-300'
                            }`}>
                              {cp.detected_type}
                            </span>
                          </td>
                          <td className="px-3 py-2 font-mono text-[10.5px] max-w-[240px]">
                            <span className={cp.is_pii || isFlagged ? 'text-rose-300' : 'text-slate-400'}>{realVal.slice(0, 26)}</span>
                            <span className="text-slate-600 mx-1">→</span>
                            <span className={cp.strategy === 'drop' ? 'text-slate-500' : 'text-emerald-300'}>
                              {cp.strategy === 'drop' ? '(dropped)' : synthVal.slice(0, 26)}
                            </span>
                          </td>
                          <td className="px-3 py-2">
                            <select
                              aria-label={`Strategy for column ${cp.name}`}
                              value={cp.strategy}
                              onChange={(e) => updateStrategy(activeTable, cp.name, e.target.value as SynthStrategy)}
                              className="rounded bg-slate-950 border border-slate-700 px-2 py-1 font-mono text-[10.5px] text-slate-200"
                            >
                              {Object.entries(STRATEGY_LABELS).map(([k, lbl]) => (
                                <option key={k} value={k}>{lbl}</option>
                              ))}
                            </select>
                          </td>
                          <td className="px-3 py-2 text-right whitespace-nowrap">
                            {['suspected_person_name', 'ambiguous_string', 'categorical'].includes(cp.detected_type) && cp.strategy !== 'keep_fk' && (
                              <button
                                type="button"
                                onClick={() => toggleApproveVerbatim(activeTable, cp.name)}
                                className={`rounded border px-2 py-1 font-mono text-[10px] font-semibold ${
                                  isApproved
                                    ? 'border-emerald-500/50 bg-emerald-500/15 text-emerald-300'
                                    : 'border-slate-700 bg-slate-950 text-slate-300 hover:border-amber-400/60'
                                }`}
                              >
                                {isApproved ? 'Approved ✓' : 'Approve Verbatim'}
                              </button>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}

            {/* TAB 3: Side-by-Side Real vs Synthetic Diff Viewer */}
            {tab === 'preview' && (() => {
              const rRows = realTables[activeTable] ?? [];
              const sRows = synthTables[activeTable] ?? [];
              const cols = rRows.length ? Object.keys(rRows[0]).slice(0, 6) : [];
              const piiSet = new Set(schemaInfo.tables[activeTable]?.columns.filter((c) => c.is_pii || c.needs_review).map((c) => c.name));
              return (
                <div className="rounded border border-slate-800 bg-[#0c1412] overflow-x-auto">
                  <div className="px-3 py-2 border-b border-slate-800 font-mono text-[10.5px] text-slate-300 flex flex-wrap justify-between gap-2">
                    <span>Inline Cell Diff (first 8 rows) — Replaced PII / Pseudonymized values highlighted</span>
                    <span className="text-emerald-300">Red = Real · Emerald = Replaced Synthetic</span>
                  </div>
                  <table className="w-full text-left font-mono text-[10.5px] border-collapse">
                    <thead className="bg-slate-950 border-b border-slate-800 text-slate-400">
                      <tr>
                        <th className="px-2.5 py-2">#</th>
                        {cols.map((c) => <th key={c} className="px-2.5 py-2">{c}</th>)}
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60">
                      {rRows.slice(0, 8).map((r, ri) => {
                        const sr = sRows[ri] ?? {};
                        return (
                          <tr key={ri} className="hover:bg-slate-900/40">
                            <td className="px-2.5 py-2 text-slate-500">{ri + 1}</td>
                            {cols.map((c) => {
                              const rv = String(r[c] ?? '—');
                              const sv = String(sr[c] ?? '—');
                              const changed = rv !== sv;
                              return (
                                <td key={c} className="px-2.5 py-2 whitespace-nowrap">
                                  {changed ? (
                                    <div className="space-y-0.5">
                                      <div className={piiSet.has(c) ? 'text-rose-400 line-through opacity-80' : 'text-slate-500 line-through'}>{rv.slice(0, 22)}</div>
                                      <div className="text-emerald-300 font-semibold">{sv.slice(0, 22)}</div>
                                    </div>
                                  ) : (
                                    <span className="text-slate-300">{rv.slice(0, 22)}</span>
                                  )}
                                </td>
                              );
                            })}
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              );
            })()}

            {/* TAB 4: CLI */}
            {tab === 'cli' && (
              <div className="rounded border border-slate-800 bg-[#0c1412] p-5 space-y-3 max-w-3xl">
                <h3 className="font-mono text-sm font-bold text-white">Zero-Dependency Python CLI (Strict Mode Default)</h3>
                <p className="text-xs text-slate-400">
                  Pure Python 3.10+ stdlib (0 external packages). Handles UTF-8 BOM, European `;` CSVs, RFC 4180 quoted newlines, cyclic FKs, low-cardinality repeated person names, and opaque string columns.
                </p>
                <pre className="rounded bg-slate-950 border border-slate-800 p-4 text-xs font-mono text-emerald-300 overflow-auto">
{`pip install git+https://github.com/jaimecab/LocalTwin.git

# Strict mode (default): pseudonymizes ambiguous text & suspected names
localtwin synth ./prod_export \\
  --out ./ci_synthetic_seed \\
  --privacy-mode strict \\
  --allow-verbatim status,custom_tier \\
  --scale ${scale}.0 --seed ${seed} \\
  --audit ./localtwin_audit_certificate.html

# Independent audit (exits 2 if ANY leakage or unreviewed verbatim reuse found)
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
