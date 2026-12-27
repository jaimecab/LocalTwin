import React from 'react';
import type { DataRow } from '../engine/types';

interface OverlayHistogramProps {
  colName: string;
  realRows: DataRow[];
  synthRows: DataRow[];
}

export const OverlayHistogram: React.FC<OverlayHistogramProps> = ({ colName, realRows, synthRows }) => {
  const realVals = realRows.map((r) => Number(r[colName])).filter(Number.isFinite);
  const synthVals = synthRows.map((r) => Number(r[colName])).filter(Number.isFinite);
  if (!realVals.length || !synthVals.length) {
    return <div className="h-52 flex items-center justify-center text-xs text-slate-500">Select a numeric column to inspect distribution overlap.</div>;
  }

  const minV = Math.min(...realVals, ...synthVals);
  const maxV = Math.max(...realVals, ...synthVals);
  const span = Math.max(maxV - minV, 1e-6);
  const bins = 18;
  const rHist = new Array<number>(bins).fill(0);
  const sHist = new Array<number>(bins).fill(0);
  realVals.forEach((v) => { const idx = Math.min(bins - 1, Math.floor(((v - minV) / span) * bins)); rHist[idx]++; });
  synthVals.forEach((v) => { const idx = Math.min(bins - 1, Math.floor(((v - minV) / span) * bins)); sHist[idx]++; });
  const rPct = rHist.map((c) => (c / realVals.length) * 100);
  const sPct = sHist.map((c) => (c / synthVals.length) * 100);
  const maxPct = Math.max(...rPct, ...sPct, 1);

  const W = 540, H = 220;
  const pad = { top: 18, right: 16, bottom: 34, left: 42 };
  const plotW = W - pad.left - pad.right;
  const plotH = H - pad.top - pad.bottom;
  const bw = plotW / bins;

  const fmt = (n: number) => Math.abs(n) >= 1000 ? `${(n / 1000).toFixed(1)}k` : n.toFixed(n < 10 ? 2 : 0);

  return (
    <div className="w-full">
      <div className="flex items-center justify-between mb-2 text-[11px]">
        <span className="font-mono text-slate-200 font-semibold">{colName}</span>
        <div className="flex items-center gap-4">
          <span className="inline-flex items-center gap-1.5 text-cyan-300"><span className="w-2.5 h-2.5 rounded-sm bg-cyan-400/75" /> Real</span>
          <span className="inline-flex items-center gap-1.5 text-amber-300"><span className="w-2.5 h-2.5 rounded-sm bg-amber-400/75" /> Synthetic Twin</span>
        </div>
      </div>
      <svg viewBox={`0 0 ${W} ${H}`} className="w-full h-56">
        {[0, 0.25, 0.5, 0.75, 1].map((t, i) => {
          const y = pad.top + (1 - t) * plotH;
          return (
            <g key={i}>
              <line x1={pad.left} y1={y} x2={W - pad.right} y2={y} stroke="#1e293b" strokeDasharray="3 3" />
              <text x={pad.left - 6} y={y + 3.5} textAnchor="end" fontSize="9.5" fill="#64748b" fontFamily="monospace">
                {(maxPct * t).toFixed(0)}%
              </text>
            </g>
          );
        })}
        {rPct.map((rp, i) => {
          const x = pad.left + i * bw;
          const rh = (rp / maxPct) * plotH;
          const sh = (sPct[i] / maxPct) * plotH;
          return (
            <g key={i}>
              <rect x={x + 1} y={pad.top + plotH - rh} width={Math.max(2, bw * 0.48)} height={Math.max(1, rh)} rx="2" fill="#22d3ee" opacity="0.85" />
              <rect x={x + bw * 0.5} y={pad.top + plotH - sh} width={Math.max(2, bw * 0.45)} height={Math.max(1, sh)} rx="2" fill="#f59e0b" opacity="0.82" />
            </g>
          );
        })}
        <line x1={pad.left} y1={pad.top + plotH} x2={W - pad.right} y2={pad.top + plotH} stroke="#475569" />
        {[0, 0.25, 0.5, 0.75, 1].map((t, i) => (
          <text
            key={i}
            x={pad.left + t * plotW}
            y={H - 12}
            textAnchor={i === 0 ? 'start' : i === 4 ? 'end' : 'middle'}
            fontSize="9.5"
            fill="#94a3b8"
            fontFamily="monospace"
          >
            {fmt(minV + span * t)}
          </text>
        ))}
      </svg>
    </div>
  );
};

interface CorrComparisonProps {
  realCorr: Record<string, number>;
  synthCorr: Record<string, number>;
}

export const CorrelationComparison: React.FC<CorrComparisonProps> = ({ realCorr, synthCorr }) => {
  const keys = Object.keys(realCorr);
  if (!keys.length) {
    return <div className="h-44 flex items-center justify-center text-xs text-slate-500">Need ≥2 numeric columns for correlation audit.</div>;
  }

  return (
    <div className="space-y-2.5 max-h-[340px] overflow-auto pr-1">
      {keys.map((k) => {
        const [c1, c2] = k.split('__');
        const rc = realCorr[k] ?? 0;
        const sc = synthCorr[k] ?? 0;
        const delta = Math.abs(rc - sc);
        const good = delta <= 0.1;
        return (
          <div key={k} className="rounded-lg bg-slate-950/90 border border-slate-800/90 p-2.5 space-y-1.5">
            <div className="flex items-center justify-between gap-2 text-[11px]">
              <span className="font-mono text-slate-200 truncate">{c1} ↔ {c2}</span>
              <span className={`font-mono text-[10px] px-1.5 py-0.5 rounded border ${good ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300' : 'bg-amber-500/15 border-amber-500/40 text-amber-200'}`}>
                Δ {delta.toFixed(3)}
              </span>
            </div>
            <div className="space-y-1">
              <div className="flex items-center gap-2 text-[10px]">
                <span className="w-10 text-cyan-400 font-mono">Real</span>
                <div className="flex-1 h-2 bg-slate-900 rounded-full relative overflow-hidden">
                  <div className="absolute top-0 bottom-0 left-1/2 w-px bg-slate-700" />
                  <div
                    className="h-full bg-cyan-400 rounded-full"
                    style={{
                      position: 'absolute',
                      left: rc >= 0 ? '50%' : `${50 + rc * 50}%`,
                      width: `${Math.abs(rc) * 50}%`,
                    }}
                  />
                </div>
                <span className="w-11 text-right font-mono text-cyan-200">{rc.toFixed(2)}</span>
              </div>
              <div className="flex items-center gap-2 text-[10px]">
                <span className="w-10 text-amber-400 font-mono">Twin</span>
                <div className="flex-1 h-2 bg-slate-900 rounded-full relative overflow-hidden">
                  <div className="absolute top-0 bottom-0 left-1/2 w-px bg-slate-700" />
                  <div
                    className="h-full bg-amber-400 rounded-full"
                    style={{
                      position: 'absolute',
                      left: sc >= 0 ? '50%' : `${50 + sc * 50}%`,
                      width: `${Math.abs(sc) * 50}%`,
                    }}
                  />
                </div>
                <span className="w-11 text-right font-mono text-amber-200">{sc.toFixed(2)}</span>
              </div>
            </div>
          </div>
        );
      })}
    </div>
  );
};
