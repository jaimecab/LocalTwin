import type { AuditReport, SchemaInfo, TableAuditReport, TablesMap } from './types';
import { pearson } from './copula';
import { detectSchemaAndRelationships } from './piiDetector';

function ksStatistic(a: number[], b: number[]): number {
  if (!a.length || !b.length) return 0;
  const sa = [...a].sort((x, y) => x - y);
  const sb = [...b].sort((x, y) => x - y);
  let ia = 0, ib = 0, maxD = 0;
  while (ia < sa.length && ib < sb.length) {
    if (sa[ia] <= sb[ib]) ia++;
    else ib++;
    const d = Math.abs(ia / sa.length - ib / sb.length);
    if (d > maxD) maxD = d;
  }
  return maxD;
}

function tvdStatistic(a: string[], b: string[]): number {
  if (!a.length || !b.length) return 0;
  const ca = new Map<string, number>();
  const cb = new Map<string, number>();
  for (const x of a) ca.set(x, (ca.get(x) ?? 0) + 1);
  for (const x of b) cb.set(x, (cb.get(x) ?? 0) + 1);
  const keys = new Set([...ca.keys(), ...cb.keys()]);
  let sum = 0;
  for (const k of keys) {
    sum += Math.abs((ca.get(k) ?? 0) / a.length - (cb.get(k) ?? 0) / b.length);
  }
  return 0.5 * sum;
}

function medianDcr(realVecs: number[][], synthVecs: number[][], maxSample = 180): number {
  if (!realVecs.length || !synthVecs.length) return 0;
  const dim = realVecs[0].length;
  if (!dim) return 0;
  const mins = Array.from({ length: dim }, (_, j) => Math.min(...realVecs.map((r) => r[j])));
  const spans = Array.from({ length: dim }, (_, j) => Math.max(Math.max(...realVecs.map((r) => r[j])) - mins[j], 1e-9));
  const rn = realVecs.slice(0, maxSample).map((r) => r.map((v, j) => (v - mins[j]) / spans[j]));
  const sn = synthVecs.slice(0, maxSample).map((s) => s.map((v, j) => (v - mins[j]) / spans[j]));
  const dists = sn.map((sv) => {
    let best = Infinity;
    for (const rv of rn) {
      let sq = 0;
      for (let j = 0; j < dim; j++) sq += (sv[j] - rv[j]) ** 2;
      const d = Math.sqrt(sq);
      if (d < best) best = d;
    }
    return best;
  }).sort((x, y) => x - y);
  return dists[Math.floor(dists.length / 2)];
}

export function auditTables(
  realTables: TablesMap,
  synthTables: TablesMap,
  schemaInfo?: SchemaInfo
): AuditReport {
  const info = schemaInfo ?? detectSchemaAndRelationships(realTables);
  let totalSynthRows = 0;
  let exactRowLeaks = 0;
  let totalPiiTokens = 0;
  let piiTokenLeaks = 0;
  const fidelityScores: number[] = [];
  const corrErrors: number[] = [];
  const dcrMedians: number[] = [];
  const tableReports: Record<string, TableAuditReport> = {};

  for (const [tname, realRows] of Object.entries(realTables)) {
    const synthRows = synthTables[tname] ?? [];
    if (!realRows.length || !synthRows.length) continue;
    const cols = info.tables[tname].columns.filter((c) => c.strategy !== 'drop').map((c) => c.name);
    totalSynthRows += synthRows.length;

    const realSigs = new Set(realRows.map((r) => JSON.stringify(cols.map((c) => String(r[c] ?? '')))));
    const rowLeaks = synthRows.filter((r) => realSigs.has(JSON.stringify(cols.map((c) => String(r[c] ?? ''))))).length;
    exactRowLeaks += rowLeaks;

    let tPiiTotal = 0;
    let tPiiLeaks = 0;
    for (const cp of info.tables[tname].columns) {
      if (!cp.is_pii || cp.strategy === 'drop') continue;
      const realToks = new Set(realRows.map((r) => String(r[cp.name] ?? '').trim().toLowerCase()).filter(Boolean));
      const synthToks = synthRows.map((r) => String(r[cp.name] ?? '').trim().toLowerCase()).filter(Boolean);
      tPiiTotal += synthToks.length;
      tPiiLeaks += synthToks.filter((tok) => realToks.has(tok)).length;
    }
    totalPiiTokens += tPiiTotal;
    piiTokenLeaks += tPiiLeaks;

    const colFidelity: Record<string, number> = {};
    const numCols: string[] = [];
    for (const cp of info.tables[tname].columns) {
      if (cp.strategy === 'drop' || cp.strategy === 'keep_fk' || cp.strategy === 'synthetic_id' || cp.strategy === 'hash') continue;
      const cn = cp.name;
      if (cp.detected_type === 'numeric') {
        const ra = realRows.map((r) => Number(r[cn])).filter(Number.isFinite);
        const sb = synthRows.map((r) => Number(r[cn])).filter(Number.isFinite);
        if (ra.length && sb.length) {
          const score = Math.round((1 - ksStatistic(ra, sb)) * 10000) / 100;
          colFidelity[cn] = score;
          fidelityScores.push(score);
          numCols.push(cn);
        }
      } else if (cp.detected_type === 'categorical' || cp.detected_type === 'boolean') {
        const raS = realRows.map((r) => String(r[cn] ?? ''));
        const sbS = synthRows.map((r) => String(r[cn] ?? ''));
        const score = Math.round((1 - tvdStatistic(raS, sbS)) * 10000) / 100;
        colFidelity[cn] = score;
        fidelityScores.push(score);
      }
    }

    const realCorr: Record<string, number> = {};
    const synthCorr: Record<string, number> = {};
    if (numCols.length >= 2) {
      const rVecs: number[][] = [];
      const sVecs: number[][] = [];
      const rCols = new Map<string, number[]>(numCols.map((c) => [c, []]));
      const sCols = new Map<string, number[]>(numCols.map((c) => [c, []]));
      for (const r of realRows) {
        const vals = numCols.map((c) => Number(r[c]));
        if (vals.every(Number.isFinite)) {
          rVecs.push(vals);
          numCols.forEach((c, i) => rCols.get(c)!.push(vals[i]));
        }
      }
      for (const s of synthRows) {
        const vals = numCols.map((c) => Number(s[c]));
        if (vals.every(Number.isFinite)) {
          sVecs.push(vals);
          numCols.forEach((c, i) => sCols.get(c)!.push(vals[i]));
        }
      }
      if (rVecs.length && sVecs.length) {
        dcrMedians.push(medianDcr(rVecs, sVecs));
        for (let i = 0; i < numCols.length; i++) {
          for (let j = i + 1; j < numCols.length; j++) {
            const c1 = numCols[i], c2 = numCols[j];
            const rc = pearson(rCols.get(c1)!, rCols.get(c2)!);
            const sc = pearson(sCols.get(c1)!, sCols.get(c2)!);
            const key = `${c1}__${c2}`;
            realCorr[key] = Math.round(rc * 1000) / 1000;
            synthCorr[key] = Math.round(sc * 1000) / 1000;
            corrErrors.push(Math.abs(rc - sc));
          }
        }
      }
    }

    tableReports[tname] = {
      real_rows: realRows.length,
      synth_rows: synthRows.length,
      exact_row_leaks: rowLeaks,
      pii_token_leaks: tPiiLeaks,
      column_fidelity: colFidelity,
      numeric_columns: numCols,
      real_correlations: realCorr,
      synth_correlations: synthCorr,
    };
  }

  let fkTotal = 0, fkValid = 0;
  for (const rel of info.relationships) {
    const validPks = new Set((synthTables[rel.parent_table] ?? []).map((r) => String(r[rel.parent_column] ?? '')));
    for (const r of synthTables[rel.child_table] ?? []) {
      fkTotal++;
      if (validPks.has(String(r[rel.child_column] ?? ''))) fkValid++;
    }
  }

  const exactLeakPct = Math.round((100000 * exactRowLeaks) / Math.max(totalSynthRows, 1)) / 1000;
  const piiLeakPct = totalPiiTokens ? Math.round((100000 * piiTokenLeaks) / totalPiiTokens) / 1000 : 0;
  const statFidelityPct = fidelityScores.length ? Math.round((fidelityScores.reduce((a, b) => a + b, 0) / fidelityScores.length) * 100) / 100 : 100;
  const corrPresPct = corrErrors.length ? Math.round((1 - corrErrors.reduce((a, b) => a + b, 0) / corrErrors.length) * 10000) / 100 : 100;
  const fkIntegrityPct = fkTotal ? Math.round((10000 * fkValid) / fkTotal) / 100 : 100;
  const medianDcrVal = dcrMedians.length ? Math.round((dcrMedians.reduce((a, b) => a + b, 0) / dcrMedians.length) * 10000) / 10000 : 0;

  return {
    summary: {
      exact_row_leakage_pct: exactLeakPct,
      pii_token_leakage_pct: piiLeakPct,
      statistical_fidelity_pct: statFidelityPct,
      correlation_preservation_pct: corrPresPct,
      fk_integrity_pct: fkIntegrityPct,
      median_dcr: medianDcrVal,
      total_synth_rows: totalSynthRows,
      pass_privacy: exactLeakPct === 0 && piiLeakPct === 0,
      pass_integrity: fkIntegrityPct === 100,
    },
    tables: tableReports,
  };
}
