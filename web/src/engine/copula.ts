import type { DataRow, PrivacyMode, SchemaInfo, TablesMap, TableSchema } from './types';
import { detectSchemaAndRelationships } from './piiDetector';

const FIRST_NAMES = [
  'Lukas', 'Sofia', 'Mateo', 'Hannah', 'Arjun', 'Claire', 'Yuki', 'David',
  'Amira', 'Noah', 'Elena', 'Tomas', 'Priya', 'Owen', 'Nadia', 'Leo',
  'Freya', 'Hugo', 'Maya', 'Rafael', 'Ines', 'Victor', 'Aisha', 'Daniel',
  'Klara', 'Sora', 'Marco', 'Tessa', 'Kofi', 'Laura', 'Anton', 'Camila',
];
const LAST_NAMES = [
  'Lindqvist', 'Moreau', 'Patel', 'Okafor', 'Kowalski', 'Nakamura', 'Bauer',
  'Castillo', 'Haddad', 'Jensen', 'Santos', 'Dubois', 'Novak', 'Rossi',
  'Bergstrom', 'Mercer', 'Alvarez', 'Takahashi', 'Vogel', 'Reyes', 'Kerr',
  'Sato', 'Houghton', 'Ferro', 'Mendez', 'Lind', 'Boyle', 'Ibarra',
];
const SYNTH_DOMAINS = ['example.invalid', 'synthmail.test', 'localtwin.example', 'fakebox.invalid'];
const STREETS = ['Oakridge Ave', 'Harbor Rd', 'Maple Lane', 'Cedar Way', 'Birch Blvd', 'Elm Court'];
const CITIES = ['Northbridge', 'Westport', 'Riverdale', 'Fairview', 'Clearwater', 'Highland'];
const COUNTRIES = ['DE', 'FR', 'NL', 'ES', 'IT', 'BE'];

/** Deterministic fast PRNG (Mulberry32) */
function makeRng(seed: number) {
  let a = seed >>> 0;
  const rand = () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const choice = <T,>(arr: T[]): T => arr[Math.floor(rand() * arr.length)];
  const randInt = (lo: number, hi: number): number => lo + Math.floor(rand() * (hi - lo + 1));
  const gauss = (): number => {
    let u = 0;
    let v = 0;
    while (u === 0) u = rand();
    while (v === 0) v = rand();
    return Math.sqrt(-2.0 * Math.log(u)) * Math.cos(2.0 * Math.PI * v);
  };
  return { rand, choice, randInt, gauss };
}

function erf(x: number): number {
  const sign = x < 0 ? -1 : 1;
  const ax = Math.abs(x);
  const t = 1.0 / (1.0 + 0.3275911 * ax);
  const y = 1.0 - (((((1.061405429 * t - 1.453152027) * t) + 1.421413741) * t - 0.284496736) * t + 0.254829592) * t * Math.exp(-ax * ax);
  return sign * y;
}

export function normCdf(x: number): number {
  return 0.5 * (1.0 + erf(x / Math.SQRT2));
}

export function normInv(pRaw: number): number {
  const p = Math.min(Math.max(pRaw, 1e-6), 1 - 1e-6);
  const a = [-39.69683028665376, 220.9460984245205, -275.9285104469687, 138.357751867269, -30.66479806614716, 2.506628277459239];
  const b = [-54.47609879822406, 161.5858368580409, -155.6989798598866, 66.80131188771972, -13.28068155288572];
  const c = [-0.007784894002430293, -0.3223964580411365, -2.400758277161838, -2.549732539343734, 4.374664141464968, 2.938163982698783];
  const d = [0.007784695709041462, 0.3224671290700398, 2.445134137142996, 3.754408661907416];
  const plow = 0.02425;
  const phigh = 1 - plow;
  if (p < plow) {
    const q = Math.sqrt(-2 * Math.log(p));
    return (((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5]) /
      ((((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1);
  }
  if (p <= phigh) {
    const q = p - 0.5;
    const r = q * q;
    return (((((a[0] * r + a[1]) * r + a[2]) * r + a[3]) * r + a[4]) * r + a[5]) * q /
      (((((b[0] * r + b[1]) * r + b[2]) * r + b[3]) * r + b[4]) * r + 1);
  }
  const q = Math.sqrt(-2 * Math.log(1 - p));
  return -(((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5]) /
    ((((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1);
}

export function pearson(xs: number[], ys: number[]): number {
  const n = xs.length;
  if (n < 2) return 0;
  const mx = xs.reduce((a, b) => a + b, 0) / n;
  const my = ys.reduce((a, b) => a + b, 0) / n;
  let num = 0, sx = 0, sy = 0;
  for (let i = 0; i < n; i++) {
    const dx = xs[i] - mx;
    const dy = ys[i] - my;
    num += dx * dy;
    sx += dx * dx;
    sy += dy * dy;
  }
  const den = Math.sqrt(sx) * Math.sqrt(sy);
  if (den === 0) return 0;
  return Math.max(-1, Math.min(1, num / den));
}

function cholesky(mat: number[][]): number[][] {
  const n = mat.length;
  const L: number[][] = Array.from({ length: n }, () => new Array(n).fill(0));
  for (let i = 0; i < n; i++) {
    for (let j = 0; j <= i; j++) {
      let s = 0;
      for (let k = 0; k < j; k++) s += L[i][k] * L[j][k];
      if (i === j) {
        L[i][j] = Math.sqrt(Math.max(mat[i][i] - s, 1e-6));
      } else {
        L[i][j] = (mat[i][j] - s) / L[j][j];
      }
    }
  }
  return L;
}

function computeRanks(vals: number[]): number[] {
  const n = vals.length;
  const idx = Array.from({ length: n }, (_, i) => i).sort((a, b) => vals[a] - vals[b]);
  const ranks = new Array<number>(n).fill(0);
  let i = 0;
  while (i < n) {
    let j = i;
    while (j + 1 < n && vals[idx[j + 1]] === vals[idx[i]]) j++;
    const avg = (i + j) / 2 + 1;
    for (let k = i; k <= j; k++) ranks[idx[k]] = avg;
    i = j + 1;
  }
  return ranks;
}

function sampleQuantile(sortedVals: number[], u: number): number {
  const n = sortedVals.length;
  if (n === 0) return 0;
  if (n === 1) return sortedVals[0];
  const pos = Math.min(Math.max(u, 0), 1) * (n - 1);
  const lo = Math.floor(pos);
  const hi = Math.min(lo + 1, n - 1);
  const frac = pos - lo;
  return sortedVals[lo] * (1 - frac) + sortedVals[hi] * frac;
}

function genFakePii(
  piiType: string,
  idx: number,
  rng: ReturnType<typeof makeRng>,
  forbidden: Set<string>,
  prefix: string
): string {
  for (let attempt = 0; attempt < 40; attempt++) {
    const salt = idx + attempt;
    let cand = '';
    if (piiType === 'email') {
      cand = `${rng.choice(FIRST_NAMES).toLowerCase()}.${rng.choice(LAST_NAMES).toLowerCase()}${String(salt).padStart(3, '0')}@${rng.choice(SYNTH_DOMAINS)}`;
    } else if (piiType === 'full_name') {
      cand = `${rng.choice(FIRST_NAMES)} ${rng.choice(LAST_NAMES)}`;
    } else if (piiType === 'phone') {
      cand = `+1-555-${rng.randInt(100, 999)}-${rng.randInt(1000, 9999)}`;
    } else if (piiType === 'iban') {
      cand = `${rng.choice(COUNTRIES)}${rng.randInt(10, 99)}0000${rng.randInt(100000000, 999999999)}${rng.randInt(1000, 9999)}`;
    } else if (piiType === 'credit_card') {
      cand = `4000-0000-${rng.randInt(1000, 9999)}-${rng.randInt(1000, 9999)}`;
    } else if (piiType === 'ssn_dni') {
      cand = `9${rng.randInt(10, 99)}-00-${rng.randInt(1000, 9999)}`;
    } else if (piiType === 'ipv4') {
      cand = `198.51.100.${rng.randInt(1, 254)}`;
    } else if (piiType === 'address') {
      cand = `${rng.randInt(10, 999)} ${rng.choice(STREETS)}, ${rng.choice(CITIES)}`;
    } else {
      cand = `${prefix}-${String(salt).padStart(5, '0')}`;
    }
    if (!forbidden.has(cand.toLowerCase())) return cand;
  }
  return `${prefix}_${idx}_${rng.randInt(10000, 99999)}`;
}

function synthesizeSingleTable(
  tname: string,
  rows: DataRow[],
  tSchema: TableSchema,
  nSynth: number,
  rng: ReturnType<typeof makeRng>,
  parentPkLists: Map<string, string[]>
): DataRow[] {
  if (!rows.length || nSynth <= 0) return [];
  const colProfiles = tSchema.columns;
  const pkCol = tSchema.primary_key;
  const fkLookup = new Map<string, { parentTable: string; parentCol: string }>();
  for (const fk of tSchema.foreign_keys) {
    fkLookup.set(fk.column, { parentTable: fk.parent_table, parentCol: fk.parent_column });
  }

  // Joint Rank Gaussian Copula for numeric columns
  const numCols = colProfiles.filter((c) => c.strategy === 'gaussian_copula');
  const copulaValues = new Map<string, Array<number | null>>();
  if (numCols.length) {
    const sortedByCol = new Map<string, number[]>();
    const zCols: number[][] = [];
    for (const cp of numCols) {
      const cn = cp.name;
      const parsed = rows
        .map((r) => r[cn])
        .filter((v) => v !== null && v !== undefined && String(v).trim() !== '')
        .map((v) => Number(v))
        .filter(Number.isFinite);
      const sorted = parsed.length ? [...parsed].sort((a, b) => a - b) : [0];
      sortedByCol.set(cn, sorted);
      const med = sorted[Math.floor(sorted.length / 2)];
      const filled = rows.map((r) => {
        const v = Number(r[cn]);
        return r[cn] !== null && r[cn] !== undefined && String(r[cn]).trim() !== '' && Number.isFinite(v) ? v : med;
      });
      const ranks = computeRanks(filled);
      const n = ranks.length;
      zCols.push(ranks.map((rk) => normInv(rk / (n + 1))));
    }
    const d = numCols.length;
    const R: number[][] = Array.from({ length: d }, (_, i) =>
      Array.from({ length: d }, (_, j) => (i === j ? 1.0005 : pearson(zCols[i], zCols[j])))
    );
    const L = cholesky(R);
    for (const cp of numCols) copulaValues.set(cp.name, []);
    for (let s = 0; s < nSynth; s++) {
      const eps = Array.from({ length: d }, () => rng.gauss());
      for (let i = 0; i < d; i++) {
        const cp = numCols[i];
        if (rng.rand() < cp.null_rate) {
          copulaValues.get(cp.name)!.push(null);
          continue;
        }
        let zVal = 0;
        for (let k = 0; k <= i; k++) zVal += L[i][k] * eps[k];
        const u = normCdf(zVal);
        const rawV = sampleQuantile(sortedByCol.get(cp.name)!, u);
        if (cp.is_int) {
          copulaValues.get(cp.name)!.push(Math.round(rawV));
        } else if (Math.abs(rawV) > 0 && Math.abs(rawV) < 0.01) {
          copulaValues.get(cp.name)!.push(Number(rawV.toPrecision(6)));
        } else {
          copulaValues.get(cp.name)!.push(Math.round(rawV * 100) / 100);
        }
      }
    }
  }

  const forbidden = new Map<string, Set<string>>();
  for (const cp of colProfiles) {
    if (
      cp.is_pii ||
      cp.is_sensitive_text ||
      cp.strategy === 'synthetic_pii' ||
      cp.strategy === 'redact_free_text' ||
      cp.strategy === 'synthetic_token' ||
      cp.strategy === 'pseudonym_category'
    ) {
      forbidden.set(
        cp.name,
        new Set(rows.map((r) => String(r[cp.name] ?? '').trim().toLowerCase()).filter(Boolean))
      );
    }
  }

  // Bijective 1:1 pseudonym mappings (preserves frequency distribution, 0% verbatim reuse!)
  const pseudoMaps = new Map<string, Map<string, string>>();
  for (const cp of colProfiles) {
    if (cp.strategy !== 'pseudonym_category') continue;
    const cn = cp.name;
    const uniques = [...new Set(rows.map((r) => String(r[cn] ?? '').trim()).filter(Boolean))].sort();
    const forb = forbidden.get(cn) ?? new Set<string>();
    const usedSynth = new Set<string>();
    const map = new Map<string, string>();
    const colTag = cn.toUpperCase().replace(/[^A-Z]/g, '').slice(0, 6) || 'COL';
    uniques.forEach((orig, idx0) => {
      const kIdx = idx0 + 1;
      let cand = '';
      if (cp.detected_type === 'suspected_person_name' || cp.detected_type === 'full_name') {
        for (let attempt = 0; attempt < 80; attempt++) {
          let tryCand = `${rng.choice(FIRST_NAMES)} ${rng.choice(LAST_NAMES)}`;
          if (attempt >= 40) tryCand = `${tryCand} ${kIdx}`;
          if (!forb.has(tryCand.toLowerCase()) && !usedSynth.has(tryCand.toLowerCase())) {
            cand = tryCand;
            break;
          }
        }
        if (!cand) cand = `Synthetic Person ${String(kIdx).padStart(3, '0')}`;
      } else {
        cand = `CAT_${colTag}_${String(kIdx).padStart(2, '0')}`;
        let bump = 0;
        while ((forb.has(cand.toLowerCase()) || usedSynth.has(cand.toLowerCase())) && bump < 99) {
          bump++;
          cand = `CAT_${colTag}_${String(kIdx).padStart(2, '0')}_${bump}`;
        }
      }
      usedSynth.add(cand.toLowerCase());
      map.set(orig, cand);
    });
    pseudoMaps.set(cn, map);
  }

  const catPools = new Map<string, Array<string | number | boolean>>();
  const dateRanges = new Map<string, { minMs: number; spanMs: number }>();
  for (const cp of colProfiles) {
    if (cp.strategy === 'empirical_category' || cp.strategy === 'pseudonym_category') {
      const pool = rows
        .map((r) => r[cp.name])
        .filter((v): v is string | number | boolean => v !== null && v !== undefined && String(v).trim() !== '');
      catPools.set(cp.name, pool.length ? pool : ['']);
    } else if (cp.strategy === 'empirical_date') {
      const msList = rows
        .map((r) => Date.parse(String(r[cp.name] ?? '').slice(0, 10)))
        .filter(Number.isFinite);
      if (msList.length) {
        const mn = Math.min(...msList);
        const mx = Math.max(...msList);
        dateRanges.set(cp.name, { minMs: mn, spanMs: Math.max(mx - mn, 86400000) });
      } else {
        dateRanges.set(cp.name, { minMs: Date.UTC(2025, 0, 1), spanMs: 365 * 86400000 });
      }
    }
  }

  const prefix = tname.toUpperCase().replace(/[^A-Z]/g, '').slice(0, 3) || 'SYN';
  const newPks: string[] = [];
  const synthRows: DataRow[] = [];

  for (let idx = 0; idx < nSynth; idx++) {
    const out: DataRow = {};
    for (const cp of colProfiles) {
      const cn = cp.name;
      if (cp.strategy === 'drop') continue;
      if (cn === pkCol) {
        const pk = `${prefix}-${String(idx + 1).padStart(5, '0')}`;
        newPks.push(pk);
        out[cn] = pk;
      } else if (fkLookup.has(cn)) {
        const fk = fkLookup.get(cn)!;
        const pool = parentPkLists.get(`${fk.parentTable}.${fk.parentCol}`) ?? [];
        out[cn] = pool.length ? rng.choice(pool) : `${prefix}-${String(idx + 1).padStart(5, '0')}`;
      } else if (cp.strategy === 'gaussian_copula') {
        out[cn] = copulaValues.get(cn)![idx];
      } else if (cp.strategy === 'synthetic_pii') {
        out[cn] = rng.rand() < cp.null_rate ? null : genFakePii(cp.detected_type, idx + 1, rng, forbidden.get(cn)!, prefix);
      } else if (cp.strategy === 'redact_free_text') {
        if (rng.rand() < cp.null_rate) {
          out[cn] = null;
        } else {
          const src = String(rows[idx % rows.length][cn] ?? '');
          const wc = Math.max(3, Math.min(20, src.split(/\s+/).filter(Boolean).length || 5));
          const forb = forbidden.get(cn) ?? new Set<string>();
          let cand = `Synthetic note #${String(idx + 1).padStart(5, '0')} (redacted text, ${wc} tokens)`;
          let bump = 0;
          while (forb.has(cand.toLowerCase()) && bump < 50) {
            bump++;
            cand = `Synthetic note #${String(idx + 1).padStart(5, '0')}-${bump} (redacted text, ${wc} tokens)`;
          }
          out[cn] = cand;
        }
      } else if (cp.strategy === 'synthetic_token') {
        if (rng.rand() < cp.null_rate) {
          out[cn] = null;
        } else {
          const tag = cn.toUpperCase().replace(/[^A-Z]/g, '').slice(0, 4) || 'COL';
          const forb = forbidden.get(cn) ?? new Set<string>();
          let cand = `TOK-${tag}-${String(idx + 1).padStart(5, '0')}`;
          let bump = 0;
          while (forb.has(cand.toLowerCase()) && bump < 50) {
            bump++;
            cand = `TOK-${tag}-${String(idx + 1).padStart(5, '0')}-${bump}`;
          }
          out[cn] = cand;
        }
      } else if (cp.strategy === 'pseudonym_category') {
        if (rng.rand() < cp.null_rate) {
          out[cn] = null;
        } else {
          const orig = String(rng.choice(catPools.get(cn)!)).trim();
          out[cn] = pseudoMaps.get(cn)?.get(orig) ?? `CAT_${String(idx + 1).padStart(5, '0')}`;
        }
      } else if (cp.strategy === 'synthetic_id') {
        out[cn] = `${prefix}-ID-${String(idx + 1).padStart(5, '0')}`;
      } else if (cp.strategy === 'hash') {
        const src = String(rows[idx % rows.length][cn] ?? '');
        let h = 2166136261;
        for (let i = 0; i < src.length; i++) h = Math.imul(h ^ src.charCodeAt(i), 16777619);
        out[cn] = `h_${((h ^ rng.randInt(0, 99999)) >>> 0).toString(16).padStart(8, '0')}`;
      } else if (cp.strategy === 'empirical_date') {
        if (rng.rand() < cp.null_rate) {
          out[cn] = null;
        } else {
          const dr = dateRanges.get(cn)!;
          const d = new Date(dr.minMs + rng.rand() * dr.spanMs);
          out[cn] = d.toISOString().slice(0, 10);
        }
      } else {
        out[cn] = rng.rand() < cp.null_rate ? null : rng.choice(catPools.get(cn)!);
      }
    }
    synthRows.push(out);
  }

  if (pkCol) {
    parentPkLists.set(`${tname}.${pkCol}`, newPks);
  }
  return synthRows;
}

export function synthesizeTables(
  tables: TablesMap,
  options: {
    scale?: number;
    seed?: number;
    schemaInfo?: SchemaInfo;
    privacyMode?: PrivacyMode;
    allowVerbatimColumns?: string[] | Set<string>;
  } = {}
): { synthTables: TablesMap; schemaInfo: SchemaInfo } {
  const scale = options.scale ?? 1.0;
  const seed = options.seed ?? 42;
  const schemaInfo =
    options.schemaInfo ??
    detectSchemaAndRelationships(tables, {
      privacyMode: options.privacyMode ?? 'strict',
      allowVerbatimColumns: options.allowVerbatimColumns,
    });
  const rng = makeRng(seed);

  // Topological order: parents first
  const deps = new Map<string, Set<string>>();
  for (const t of Object.keys(tables)) {
    deps.set(t, new Set(schemaInfo.tables[t].foreign_keys.map((f) => f.parent_table)));
  }
  const ordered: string[] = [];
  const rem = Object.keys(tables);
  while (rem.length) {
    let progressed = false;
    for (let i = rem.length - 1; i >= 0; i--) {
      const t = rem[i];
      const dSet = deps.get(t)!;
      if ([...dSet].every((p) => ordered.includes(p))) {
        ordered.push(t);
        rem.splice(i, 1);
        progressed = true;
      }
    }
    if (!progressed) {
      ordered.push(...rem);
      break;
    }
  }

  const parentPkLists = new Map<string, string[]>();
  const synthTables: TablesMap = {};
  for (const tname of ordered) {
    const nSynth = tables[tname].length ? Math.max(1, Math.round(tables[tname].length * scale)) : 0;
    synthTables[tname] = synthesizeSingleTable(
      tname,
      tables[tname],
      schemaInfo.tables[tname],
      nSynth,
      rng,
      parentPkLists
    );
  }
  // Second-pass FK repair for cyclic/mutual FK schemas
  for (const rel of schemaInfo.relationships) {
    const validPool = parentPkLists.get(`${rel.parent_table}.${rel.parent_column}`) ?? [];
    if (!validPool.length || !synthTables[rel.child_table]) continue;
    const validSet = new Set(validPool);
    for (const row of synthTables[rel.child_table]) {
      if (!validSet.has(String(row[rel.child_column] ?? ''))) {
        row[rel.child_column] = rng.choice(validPool);
      }
    }
  }
  return { synthTables, schemaInfo };
}
