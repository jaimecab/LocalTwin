import { strToU8, unzipSync, zipSync } from 'fflate';
import type { AuditReport, DataRow, TablesMap } from './types';

function safeCsvCell(v: unknown): string {
  const s = v === null || v === undefined ? '' : String(v);
  const guarded = s && ['=', '+', '-', '@', '\t', '\r'].includes(s[0]) ? `'${s}` : s;
  if (guarded.includes(',') || guarded.includes('"') || guarded.includes('\n')) {
    return `"${guarded.replace(/"/g, '""')}"`;
  }
  return guarded;
}

export function rowsToCsv(rows: DataRow[]): string {
  if (!rows.length) return '';
  const cols = Object.keys(rows[0]);
  const lines = [cols.map(safeCsvCell).join(',')];
  for (const r of rows) {
    lines.push(cols.map((c) => safeCsvCell(r[c])).join(','));
  }
  return lines.join('\n');
}

export function parseCsvText(rawText: string): DataRow[] {
  // Strip UTF-8 BOM if present
  const text = rawText.charCodeAt(0) === 0xfeff ? rawText.slice(1) : rawText;
  const rows: string[][] = [];
  let cur = '';
  let inQ = false;
  let line: string[] = [];

  // Auto-detect delimiter from first non-empty line (`,` vs `;` vs `\t`) outside quotes
  const firstLine = text.split(/\r?\n/).find((l) => l.trim().length > 0) ?? '';
  let delim = ',';
  let bestCount = 0;
  for (const cand of [',', ';', '\t']) {
    let q = false;
    let cnt = 0;
    for (let k = 0; k < firstLine.length; k++) {
      if (firstLine[k] === '"') q = !q;
      else if (!q && firstLine[k] === cand) cnt++;
    }
    if (cnt > bestCount) {
      bestCount = cnt;
      delim = cand;
    }
  }
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inQ) {
      if (ch === '"' && text[i + 1] === '"') { cur += '"'; i++; }
      else if (ch === '"') inQ = false;
      else cur += ch;
    } else {
      if (ch === '"') inQ = true;
      else if (ch === delim) { line.push(cur); cur = ''; }
      else if (ch === '\n' || ch === '\r') {
        if (ch === '\r' && text[i + 1] === '\n') i++;
        line.push(cur); cur = '';
        if (line.some((cell) => cell.trim() !== '')) rows.push(line);
        line = [];
      } else cur += ch;
    }
  }
  if (cur || line.length) {
    line.push(cur);
    if (line.some((cell) => cell.trim() !== '')) rows.push(line);
  }
  if (rows.length < 2) return [];
  const headers = rows[0].map((h, i) => h.trim() || `col_${i}`);
  return rows.slice(1).map((r) => {
    const obj: DataRow = {};
    headers.forEach((h, i) => {
      const val = (r[i] ?? '').trim();
      obj[h] = val === '' ? null : val;
    });
    return obj;
  });
}

/** Lightweight pure-MIT .xlsx parser using fflate + DOMParser (zero SheetJS dependency). */
export async function parseXlsxFile(file: File): Promise<TablesMap> {
  const buf = new Uint8Array(await file.arrayBuffer());
  const files = unzipSync(buf);
  const decoder = new TextDecoder('utf-8');
  const parser = new DOMParser();

  // Shared strings
  const shared: string[] = [];
  if (files['xl/sharedStrings.xml']) {
    const doc = parser.parseFromString(decoder.decode(files['xl/sharedStrings.xml']), 'application/xml');
    doc.querySelectorAll('si').forEach((si) => {
      const txt = [...si.querySelectorAll('t')].map((t) => t.textContent ?? '').join('');
      shared.push(txt);
    });
  }

  // Workbook sheet names
  const sheetNames: string[] = [];
  if (files['xl/workbook.xml']) {
    const wbDoc = parser.parseFromString(decoder.decode(files['xl/workbook.xml']), 'application/xml');
    wbDoc.querySelectorAll('sheet').forEach((sh) => {
      sheetNames.push(sh.getAttribute('name') ?? `sheet_${sheetNames.length + 1}`);
    });
  }

  const out: TablesMap = {};
  const sheetKeys = Object.keys(files).filter((k) => /^xl\/worksheets\/sheet\d+\.xml$/.test(k)).sort();
  sheetKeys.forEach((key, idx) => {
    const sDoc = parser.parseFromString(decoder.decode(files[key]), 'application/xml');
    const matrix: string[][] = [];
    sDoc.querySelectorAll('row').forEach((rowEl) => {
      const rVals: string[] = [];
      rowEl.querySelectorAll('c').forEach((cEl) => {
        const ref = cEl.getAttribute('r') ?? '';
        const colLetters = ref.replace(/\d+/g, '');
        let colIdx = 0;
        for (let i = 0; i < colLetters.length; i++) {
          colIdx = colIdx * 26 + (colLetters.charCodeAt(i) - 64);
        }
        colIdx = Math.max(0, colIdx - 1);
        const type = cEl.getAttribute('t');
        const vText = cEl.querySelector('v')?.textContent ?? '';
        let val = vText;
        if (type === 's') val = shared[Number(vText)] ?? '';
        else if (type === 'inlineStr') val = cEl.querySelector('t')?.textContent ?? '';
        while (rVals.length <= colIdx) rVals.push('');
        rVals[colIdx] = val;
      });
      if (rVals.some((x) => x !== '')) matrix.push(rVals);
    });
    if (matrix.length >= 2) {
      const base = sheetNames.length === 1 ? file.name.replace(/\.xlsx$/i, '') : (sheetNames[idx] ?? `sheet_${idx + 1}`);
      const cleanName = base.toLowerCase().replace(/[^a-z0-9_]+/g, '_').replace(/^_|_$/g, '') || `sheet_${idx + 1}`;
      const headers = matrix[0].map((h, i) => h.trim() || `col_${i}`);
      out[cleanName] = matrix.slice(1).map((r) => {
        const obj: DataRow = {};
        headers.forEach((h, i) => { obj[h] = (r[i] ?? '').trim() || null; });
        return obj;
      });
    }
  });
  return out;
}

export function downloadBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function exportTablesZip(synthTables: TablesMap, audit: AuditReport) {
  const zipObj: Record<string, Uint8Array> = {};
  for (const [name, rows] of Object.entries(synthTables)) {
    zipObj[`${name}_synthetic.csv`] = strToU8(rowsToCsv(rows));
  }
  zipObj['audit_summary.json'] = strToU8(JSON.stringify(audit, null, 2));
  const zipped = zipSync(zipObj, { level: 6 });
  downloadBlob(new Blob([zipped.buffer as ArrayBuffer], { type: 'application/zip' }), 'localtwin_synthetic_bundle.zip');
}

async function sha256Hex(text: string): Promise<string> {
  const enc = new TextEncoder().encode(text);
  const buf = await crypto.subtle.digest('SHA-256', enc);
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function escHtml(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

export async function downloadAuditCertificate(real: TablesMap, synth: TablesMap, audit: AuditReport, seed: number) {
  const realHash = await sha256Hex(JSON.stringify(Object.entries(real).map(([k, v]) => [k, v.length, v.slice(0, 20)])));
  const synthHash = await sha256Hex(JSON.stringify(Object.entries(synth).map(([k, v]) => [k, v.length, v.slice(0, 20)])));
  const s = audit.summary;
  const pass = s.pass_privacy && s.pass_integrity;
  const badgeColor = pass ? '#10b981' : '#f59e0b';
  const rowsHtml = Object.entries(audit.tables)
    .map(([tn, tr]) => `<tr><td><code>${escHtml(tn)}</code></td><td>${tr.real_rows} → ${tr.synth_rows}</td><td>${tr.exact_row_leaks}</td><td>${tr.pii_token_leaks}</td><td>${Object.keys(tr.real_correlations).length} pairs</td></tr>`)
    .join('');

  const warnHtml = s.warnings.length
    ? `<div style="margin-top:14px;padding:12px 16px;border-radius:10px;border:1px solid #f59e0b55;background:#f59e0b14;font-size:12px;color:#fde68a"><strong>Review &amp; Privacy Warnings</strong><ul style="margin:6px 0 0;padding-left:18px">${s.warnings.slice(0, 20).map((w) => `<li>${escHtml(w)}</li>`).join('')}</ul></div>`
    : '';

  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"/><title>LocalTwin Audit Certificate</title>
<style>body{font-family:system-ui,sans-serif;background:#020617;color:#e2e8f0;padding:32px;margin:0}
.card{max-width:900px;margin:0 auto;background:#0f172a;border:1px solid #334155;border-radius:16px;padding:28px}
.badge{display:inline-block;padding:4px 12px;border-radius:999px;font-size:11px;font-weight:700;background:${badgeColor}22;color:${badgeColor};border:1px solid ${badgeColor}66}
.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:20px 0}
.kpi{background:#020617;border:1px solid #1e293b;border-radius:12px;padding:14px}
.lbl{font-size:11px;color:#94a3b8;text-transform:uppercase}.val{font-size:24px;font-weight:700;font-family:monospace;margin-top:6px;color:#34d399}
table{width:100%;border-collapse:collapse;margin-top:16px;font-size:13px}
th,td{padding:10px 12px;border-bottom:1px solid #1e293b;text-align:left}th{color:#94a3b8;font-size:11px;text-transform:uppercase}
code{color:#67e8f9}.fp{font-size:11px;color:#64748b;margin-top:20px;font-family:monospace;word-break:break-all}</style></head>
<body><div class="card"><span class="badge">${pass ? 'HEURISTIC AUDIT PASSED — 0 OBSERVED REUSE (NOT FORMAL DP)' : 'REVIEW REQUIRED — OBSERVED REUSE DETECTED'}</span>
<h1>LocalTwin Privacy &amp; Fidelity Audit Certificate</h1>
<div style="color:#94a3b8;font-size:12px;margin-bottom:18px">Generated ${new Date().toISOString()} · Client-Side Rank Gaussian Copula · Seed ${seed}</div>
<div class="grid">
<div class="kpi"><div class="lbl">Exact-Row Leakage</div><div class="val">${s.exact_row_leakage_pct.toFixed(2)}%</div></div>
<div class="kpi"><div class="lbl">Real PII Leakage</div><div class="val">${s.pii_token_leakage_pct.toFixed(2)}%</div></div>
<div class="kpi"><div class="lbl">Statistical Fidelity</div><div class="val" style="color:#22d3ee">${s.statistical_fidelity_pct.toFixed(1)}%</div></div>
<div class="kpi"><div class="lbl">FK Integrity</div><div class="val" style="color:#fbbf24">${s.fk_integrity_pct.toFixed(1)}%</div></div>
</div>
<table><thead><tr><th>Table</th><th>Rows (Real → Synth)</th><th>Exact Leaks</th><th>PII Leaks</th><th>Correlations</th></tr></thead><tbody>${rowsHtml}</tbody></table>
<p style="font-size:12px;color:#94a3b8;margin-top:16px">Correlation Preservation: <b>${s.correlation_preservation_pct.toFixed(1)}%</b> · Suspected Entity Reuse: <b>${s.suspected_entity_reuse_pct.toFixed(2)}%</b> · Median DCR: <b>${s.median_dcr.toFixed(4)}</b> · Total Synthetic Rows: <b>${s.total_synth_rows}</b></p>
${warnHtml}
<div class="fp">Source SHA-256: ${realHash}<br/>Synthetic Twin SHA-256: ${synthHash}</div></div></body></html>`;
  downloadBlob(new Blob([html], { type: 'text/html;charset=utf-8' }), 'localtwin_audit_certificate.html');
}
