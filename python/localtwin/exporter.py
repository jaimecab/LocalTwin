"""IO utilities & self-contained HTML privacy compliance certificate generator."""

from __future__ import annotations

import csv
import hashlib
import html
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _safe_csv_cell(val: Any) -> Any:
    if isinstance(val, str) and val and val[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + val
    return val


def load_tables_from_path(src: Path) -> dict[str, list[dict[str, Any]]]:
    """Load CSV, JSON, or SQLite .db tables cleanly with zero external dependencies."""
    tables: dict[str, list[dict[str, Any]]] = {}
    if src.is_file():
        files = [src]
    else:
        files = sorted(
            p for p in src.iterdir()
            if p.is_file() and p.suffix.lower() in {".csv", ".tsv", ".json", ".db", ".sqlite", ".sqlite3"}
        )

    for fp in files:
        ext = fp.suffix.lower()
        if ext in {".csv", ".tsv"}:
            if ext == ".tsv":
                delim = "\t"
            else:
                sample_head = fp.read_text(encoding="utf-8-sig", errors="replace")[:4096]
                first_line = sample_head.splitlines()[0] if sample_head else ""
                counts = {d: first_line.count(d) for d in (",", ";", "\t")}
                delim = max(counts, key=counts.get) if max(counts.values()) > 0 else ","
            with fp.open("r", encoding="utf-8-sig", newline="") as f:
                reader = csv.DictReader(f, delimiter=delim)
                tables[fp.stem] = [dict(r) for r in reader if any(v is not None and str(v).strip() != "" for v in r.values())]
        elif ext == ".json":
            data = json.loads(fp.read_text(encoding="utf-8"))
            if isinstance(data, list):
                tables[fp.stem] = [dict(r) for r in data if isinstance(r, dict)]
            elif isinstance(data, dict):
                for k, v in data.items():
                    if isinstance(v, list):
                        tables[str(k)] = [dict(r) for r in v if isinstance(r, dict)]
        elif ext in {".db", ".sqlite", ".sqlite3"}:
            con = sqlite3.connect(str(fp))
            con.row_factory = sqlite3.Row
            try:
                cur = con.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
                )
                for (tname,) in cur.fetchall():
                    rows = con.execute(f'SELECT * FROM "{tname}"').fetchall()
                    tables[str(tname)] = [dict(r) for r in rows]
            finally:
                con.close()
    return tables


def save_tables(tables: dict[str, list[dict[str, Any]]], out_dir: Path, fmt: str = "csv") -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    if fmt == "sqlite":
        db_path = out_dir / "synthetic_twin.db"
        if db_path.exists():
            db_path.unlink()
        con = sqlite3.connect(str(db_path))
        try:
            for tname, rows in tables.items():
                if not rows:
                    continue
                cols = list(rows[0].keys())
                ddl = ", ".join(f'"{c}" TEXT' for c in cols)
                con.execute(f'CREATE TABLE "{tname}" ({ddl})')
                placeholders = ", ".join("?" for _ in cols)
                con.executemany(
                    f'INSERT INTO "{tname}" VALUES ({placeholders})',
                    [tuple("" if r.get(c) is None else str(r.get(c)) for c in cols) for r in rows],
                )
            con.commit()
        finally:
            con.close()
        written.append(db_path)
        return written

    for tname, rows in tables.items():
        if not rows:
            continue
        if fmt == "json":
            dest = out_dir / f"{tname}.json"
            dest.write_text(json.dumps(rows, indent=2, ensure_ascii=False), encoding="utf-8")
            written.append(dest)
        else:
            dest = out_dir / f"{tname}.csv"
            cols = list(rows[0].keys())
            with dest.open("w", encoding="utf-8", newline="") as f:
                w = csv.writer(f)
                w.writerow([_safe_csv_cell(c) for c in cols])
                for r in rows:
                    w.writerow([_safe_csv_cell("" if r.get(c) is None else r.get(c)) for c in cols])
            written.append(dest)
    return written


def fingerprint_tables(tables: dict[str, list[dict[str, Any]]]) -> str:
    h = hashlib.sha256()
    for k in sorted(tables.keys()):
        h.update(k.encode("utf-8"))
        h.update(str(len(tables[k])).encode("utf-8"))
        for r in tables[k][:50]:
            h.update(json.dumps(r, sort_keys=True, ensure_ascii=False).encode("utf-8"))
    return h.hexdigest()


def render_audit_certificate_html(
    audit: dict[str, Any],
    *,
    real_sha256: str = "",
    synth_sha256: str = "",
    seed: int = 42,
) -> str:
    s = audit["summary"]
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    status_badge = (
        "HEURISTIC AUDIT PASSED — 0 OBSERVED REUSE (NOT FORMAL DP)"
        if s["pass_privacy"]
        else "WARNING — OBSERVED REUSE OR LEAKAGE DETECTED"
    )
    status_color = "#10b981" if s["pass_privacy"] else "#ef4444"

    rows_html = []
    for tname, tr in audit["tables"].items():
        rows_html.append(
            f"<tr><td><code>{html.escape(tname)}</code></td>"
            f"<td>{tr['real_rows']} → {tr['synth_rows']}</td>"
            f"<td>{tr['exact_row_leaks']}</td>"
            f"<td>{tr['pii_token_leaks']}</td>"
            f"<td>{len(tr['real_correlations'])} pairs</td></tr>"
        )

    warn_items = s.get("warnings", [])
    warn_html = ""
    if warn_items:
        li = "".join(f"<li>{html.escape(str(w))}</li>" for w in warn_items[:20])
        warn_html = f'<div style="margin-top:14px;padding:12px 16px;border-radius:10px;border:1px solid #f59e0b55;background:#f59e0b14;font-size:12px;color:#fde68a;"><strong>Review &amp; Privacy Warnings</strong><ul style="margin:6px 0 0;padding-left:18px;">{li}</ul></div>'

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>LocalTwin Privacy &amp; Fidelity Audit Certificate</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background: #020617; color: #e2e8f0; margin: 0; padding: 32px; }}
  .card {{ max-width: 920px; margin: 0 auto; background: #0f172a; border: 1px solid #334155; border-radius: 16px; padding: 28px; }}
  .badge {{ display: inline-block; padding: 4px 12px; border-radius: 999px; font-size: 11px; font-weight: 700; background: {status_color}22; color: {status_color}; border: 1px solid {status_color}66; }}
  h1 {{ margin: 10px 0 4px; font-size: 24px; color: #f8fafc; }}
  .meta {{ color: #94a3b8; font-size: 12px; margin-bottom: 20px; }}
  .grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 20px 0; }}
  .kpi {{ background: #020617; border: 1px solid #1e293b; border-radius: 12px; padding: 14px; }}
  .kpi .lbl {{ font-size: 11px; color: #94a3b8; text-transform: uppercase; letter-spacing: .04em; }}
  .kpi .val {{ font-size: 24px; font-weight: 700; font-family: monospace; margin-top: 6px; color: #34d399; }}
  .kpi .val.cyan {{ color: #22d3ee; }}
  .kpi .val.amber {{ color: #fbbf24; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 16px; font-size: 13px; }}
  th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid #1e293b; }}
  th {{ color: #94a3b8; font-size: 11px; text-transform: uppercase; }}
  code {{ color: #67e8f9; font-family: monospace; font-size: 12px; }}
  .fp {{ font-size: 11px; color: #64748b; margin-top: 20px; word-break: break-all; font-family: monospace; }}
</style>
</head>
<body>
<div class="card">
  <span class="badge">{status_badge}</span>
  <h1>LocalTwin Privacy &amp; Fidelity Audit Certificate</h1>
  <div class="meta">Generated {ts} · Engine: Rank Gaussian Copula (Apache-2.0, zero external calls) · Seed: {seed}</div>
  <div class="grid">
    <div class="kpi"><div class="lbl">Exact-Row Leakage</div><div class="val">{s['exact_row_leakage_pct']:.2f}%</div></div>
    <div class="kpi"><div class="lbl">Real PII Leakage</div><div class="val">{s['pii_token_leakage_pct']:.2f}%</div></div>
    <div class="kpi"><div class="lbl">Statistical Fidelity</div><div class="val cyan">{s['statistical_fidelity_pct']:.1f}%</div></div>
    <div class="kpi"><div class="lbl">FK Integrity</div><div class="val amber">{s['fk_integrity_pct']:.1f}%</div></div>
  </div>
  <table>
    <thead><tr><th>Table</th><th>Rows (Real → Synth)</th><th>Exact Leaks</th><th>PII Leaks</th><th>Corr Pairs Audited</th></tr></thead>
    <tbody>{''.join(rows_html)}</tbody>
  </table>
  <p style="font-size:12px;color:#94a3b8;margin-top:16px;">
    Correlation Preservation: <strong>{s['correlation_preservation_pct']:.1f}%</strong> · Suspected Entity Reuse: <strong>{s.get('suspected_entity_reuse_pct', 0.0):.2f}%</strong> · Median Nearest-Neighbor DCR: <strong>{s['median_dcr']:.4f}</strong> · Total Synthetic Rows: <strong>{s['total_synth_rows']}</strong>
  </p>
  {warn_html}
  <div class="fp">
    Source SHA-256: {html.escape(real_sha256)}<br/>
    Synthetic Twin SHA-256: {html.escape(synth_sha256)}
  </div>
</div>
</body>
</html>
"""
