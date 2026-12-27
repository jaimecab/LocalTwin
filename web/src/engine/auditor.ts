import type { AuditReport, SchemaInfo, TableAuditReport, TablesMap } from './types';
import { pearson } from './copula';
import {
  detectSchemaAndRelationships,
  extractEmbeddedPiiTokens,
  isSafeCategoricalHeader,
  isSafeShortCode,
  looksLikePersonNameOrEntity,
} from './piiDetector';

const ZW_RE = /[\u200b-\u200f\u202a-\u202e\u2060\ufeff]/g;
const normCmp = (val: unknown): string =>
  String(val ?? '')
    .normalize('NFKC')
    .replace(ZW_RE, '')
    .replace(/\s+/g, ' ')
    .trim()
    .toLowerCase();

/** Exact two-sample Kolmogorov-Smirnov statistic with proper tied-value handling. */
export function ksStatistic(a: number[], b: number[]): number {
  if (!a.length || !b.length) return 0;
  const sa = [...a].sort((x, y) => x - y);
  const sb = [...b].sort((x, y) => x - y);
  const na = sa.length;
  const nb = sb.length;
  let ia = 0, ib = 0, maxD = 0;
  while (ia < na || ib < nb) {
    let x: number;
    if (ia < na && (ib >= nb || sa[ia] < sb[ib])) x = sa[ia];
    else if (ib < nb && (ia >= na || sb[ib] < sa[ia])) x = sb[ib];
    else x = sa[ia];
    while (ia < na && sa[ia] <= x) ia++;
    while (ib < nb && sb[ib] <= x) ib++;
    const d = Math.abs(ia / na - ib / nb);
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
  for (const k of keys) sum += Math.abs((ca.get(k) ?? 0) / a.length - (cb.get(k) ?? 0) / b.length);
  return 0.5 * sum;
}

function sortedFreqTvd(a: string[], b: string[]): number {
  if (!a.length || !b.length) return 0;
  const ca = new Map<string, number>();
  const cb = new Map<string, number>();
  for (const x of a) ca.set(x, (ca.get(x) ?? 0) + 1);
  for (const x of b) cb.set(x, (cb.get(x) ?? 0) + 1);
  const fa = [...ca.values()].map((v) => v / a.length).sort((x, y) => y - x);
  const fb = [...cb.values()].map((v) => v / b.length).sort((x, y) => y - x);
  const m = Math.max(fa.length, fb.length);
  let sum = 0;
  for (let i = 0; i < m; i++) sum += Math.abs((fa[i] ?? 0) - (fb[i] ?? 0));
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
  schemaInfo?: SchemaInfo,
  options: { allowVerbatimColumns?: string[] | Set<string> } = {}
): AuditReport {
  const allowSet = new Set(
    [...(options.allowVerbatimColumns ?? []), ...(schemaInfo?.allow_verbatim_columns ?? [])]
      .map((c) => c.toLowerCase().trim())
      .filter(Boolean)
  );
  const info = schemaInfo ?? detectSchemaAndRelationships(realTables, { allowVerbatimColumns: allowSet });

  const globalRealEmbeddedPii = new Set<string>();
  for (const rRows of Object.values(realTables)) {
    for (const r of rRows) {
      for (const val of Object.values(r)) {
        if (val !== null && val !== undefined) {
          for (const tok of extractEmbeddedPiiTokens(String(val))) globalRealEmbeddedPii.add(tok);
        }
      }
    }
  }

  let totalSynthRows = 0;
  let exactRowLeaks = 0;
  let totalPiiChecks = 0;
  let piiTokenLeaks = 0;
  let totalSensitiveTextCells = 0;
  let verbatimTextReuses = 0;
  let totalSuspectedEntityCells = 0;
  let suspectedEntityReuses = 0;
  const quasiIdCols = new Set<string>();
  const unreviewedVerbatimCols = new Set<string>();
  const ambiguousProtectedCols = new Set<string>();
  const warnings: string[] = [];
  const fidelityScores: number[] = [];
  const corrErrors: number[] = [];
  const dcrMedians: number[] = [];
  const tableReports: Record<string, TableAuditReport> = {};

  for (const [tname, realRows] of Object.entries(realTables)) {
    const synthRows = synthTables[tname] ?? [];
    if (!realRows.length || !synthRows.length) continue;
    const tCols = info.tables[tname].columns;
    const cols = tCols.filter((c) => c.strategy !== 'drop').map((c) => c.name);
    totalSynthRows += synthRows.length;

    for (const cp of tCols) {
      if (cp.quasi_identifier) quasiIdCols.add(`${tname}.${cp.name}`);
    }

    const realSigs = new Set(realRows.map((r) => JSON.stringify(cols.map((c) => String(r[c] ?? '')))));
    const rowLeaks = synthRows.filter((r) => realSigs.has(JSON.stringify(cols.map((c) => String(r[c] ?? ''))))).length;
    exactRowLeaks += rowLeaks;

    let tPiiLeaks = 0;
    let tVerbatimReuses = 0;
    let tEntityReuses = 0;

    for (const cp of tCols) {
      if (cp.strategy === 'drop') continue;
      const cn = cp.name;
      const fullKey = `${tname}.${cn}`.toLowerCase();
      const isAllowlisted = allowSet.has(cn.toLowerCase().trim()) || allowSet.has(fullKey);

      const rVals = realRows.map((r) => String(r[cn] ?? '').trim()).filter(Boolean);
      const sVals = synthRows.map((r) => normCmp(r[cn])).filter(Boolean);
      const rSet = new Set(rVals.map((v) => normCmp(v)));
      const rUnique = [...new Set(rVals)].sort();

      const isStringCol =
        !['numeric', 'boolean', 'date', 'uuid_id'].includes(cp.detected_type) &&
        !['keep_fk', 'synthetic_id'].includes(cp.strategy);

      let indepPerson = false;
      if (isStringCol && rUnique.length && !isAllowlisted) {
        indepPerson = looksLikePersonNameOrEntity(rUnique).match;
      }

      const isPiiCol = cp.is_pii || indepPerson;
      if (isPiiCol && sVals.length) {
        totalPiiChecks += sVals.length;
        const leaks = sVals.filter((tok) => rSet.has(tok)).length;
        tPiiLeaks += leaks;
        piiTokenLeaks += leaks;
        if (indepPerson) {
          totalSuspectedEntityCells += sVals.length;
          tEntityReuses += leaks;
          suspectedEntityReuses += leaks;
        }
      }

      if (!isStringCol || !rVals.length) continue;

      const rAvgLen = rVals.reduce((a, v) => a + v.length, 0) / rVals.length;
      const rDistRatio = rSet.size / rVals.length;
      const isHighRiskText = isPiiCol || cp.is_sensitive_text || rAvgLen >= 28 || (rSet.size > 12 && rDistRatio >= 0.35);
      if (isHighRiskText) {
        totalSensitiveTextCells += sVals.length;
        const reuses = sVals.filter((sv) => rSet.has(sv)).length;
        tVerbatimReuses += reuses;
        verbatimTextReuses += reuses;
      }

      const isSafeCol = isAllowlisted || isSafeCategoricalHeader(cn) || isSafeShortCode(rUnique);
      if (cp.needs_review && cp.strategy === 'pseudonym_category') {
        ambiguousProtectedCols.add(`${tname}.${cn}`);
        if (cp.review_reason) warnings.push(`${tname}.${cn}: ${cp.review_reason}`);
      }
      if (!isSafeCol && sVals.length) {
        const overlapCount = sVals.filter((sv) => rSet.has(sv)).length;
        if (overlapCount > 0) {
          unreviewedVerbatimCols.add(`${tname}.${cn}`);
          warnings.push(
            `CRITICAL: ${tname}.${cn} reused ${overlapCount}/${sVals.length} original string value(s) without safe-enum classification or explicit verbatim approval.`
          );
        }
      }
    }

    for (const r of synthRows) {
      for (const c of cols) {
        const val = r[c];
        if (val === null || val === undefined) continue;
        const found = extractEmbeddedPiiTokens(String(val));
        if (found.length) {
          totalPiiChecks += found.length;
          for (const tok of found) {
            if (globalRealEmbeddedPii.has(tok)) {
              tPiiLeaks++;
              piiTokenLeaks++;
            }
          }
        }
      }
    }

    const colFidelity: Record<string, number> = {};
    const numCols: string[] = [];
    for (const cp of tCols) {
      if (['drop', 'keep_fk', 'synthetic_id', 'hash', 'redact_free_text', 'synthetic_token', 'synthetic_pii'].includes(cp.strategy)) continue;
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
      } else if (cp.strategy === 'pseudonym_category') {
        const raS = realRows.map((r) => String(r[cn] ?? ''));
        const sbS = synthRows.map((r) => String(r[cn] ?? ''));
        const score = Math.round((1 - sortedFreqTvd(raS, sbS)) * 10000) / 100;
        colFidelity[cn] = score;
        fidelityScores.push(score);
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
      verbatim_text_reuses: tVerbatimReuses,
      suspected_entity_reuses: tEntityReuses,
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
  const piiLeakPct = totalPiiChecks ? Math.round((100000 * piiTokenLeaks) / totalPiiChecks) / 1000 : 0;
  const verbatimReusePct = totalSensitiveTextCells ? Math.round((100000 * verbatimTextReuses) / totalSensitiveTextCells) / 1000 : 0;
  const suspectedEntityReusePct = totalSuspectedEntityCells
    ? Math.round((100000 * suspectedEntityReuses) / totalSuspectedEntityCells) / 1000
    : 0;
  const statFidelityPct = fidelityScores.length ? Math.round((fidelityScores.reduce((a, b) => a + b, 0) / fidelityScores.length) * 100) / 100 : 100;
  const corrPresPct = corrErrors.length ? Math.round((1 - corrErrors.reduce((a, b) => a + b, 0) / corrErrors.length) * 10000) / 100 : 100;
  const fkIntegrityPct = fkTotal ? Math.round((10000 * fkValid) / fkTotal) / 100 : 100;
  const medianDcrVal = dcrMedians.length ? Math.round((dcrMedians.reduce((a, b) => a + b, 0) / dcrMedians.length) * 10000) / 10000 : 0;

  const unreviewedUnique = [...unreviewedVerbatimCols].sort();
  const protectedUnique = [...ambiguousProtectedCols].sort();

  return {
    summary: {
      exact_row_leakage_pct: exactLeakPct,
      pii_token_leakage_pct: piiLeakPct,
      verbatim_text_reuse_pct: verbatimReusePct,
      suspected_entity_reuse_pct: suspectedEntityReusePct,
      statistical_fidelity_pct: statFidelityPct,
      correlation_preservation_pct: corrPresPct,
      fk_integrity_pct: fkIntegrityPct,
      median_dcr: medianDcrVal,
      total_synth_rows: totalSynthRows,
      quasi_identifier_columns: [...quasiIdCols].sort(),
      unreviewed_verbatim_columns: unreviewedUnique,
      ambiguous_columns_protected: protectedUnique,
      warnings,
      pass_privacy:
        exactLeakPct === 0 &&
        piiLeakPct === 0 &&
        verbatimReusePct === 0 &&
        suspectedEntityReusePct === 0 &&
        unreviewedUnique.length === 0,
      pass_integrity: fkIntegrityPct === 100,
      formal_dp: false,
    },
    tables: tableReports,
  };
}
