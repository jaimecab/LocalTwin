"""Mathematical privacy & statistical fidelity audit engine (zero external deps)."""

from __future__ import annotations

import hashlib
import json
import math
from typing import Any

from .copula import _pearson
from .pii import detect_schema_and_relationships


def _ks_statistic(a: list[float], b: list[float]) -> float:
    if not a or not b:
        return 0.0
    sa = sorted(a)
    sb = sorted(b)
    na, nb = len(sa), len(sb)
    ia = ib = 0
    max_d = 0.0
    while ia < na and ib < nb:
        if sa[ia] <= sb[ib]:
            ia += 1
        else:
            ib += 1
        d = abs(ia / na - ib / nb)
        if d > max_d:
            max_d = d
    return max_d


def _tvd(a: list[str], b: list[str]) -> float:
    if not a or not b:
        return 0.0
    ca: dict[str, int] = {}
    cb: dict[str, int] = {}
    for x in a:
        ca[x] = ca.get(x, 0) + 1
    for x in b:
        cb[x] = cb.get(x, 0) + 1
    na, nb = len(a), len(b)
    keys = set(ca) | set(cb)
    return 0.5 * sum(abs(ca.get(k, 0) / na - cb.get(k, 0) / nb) for k in keys)


def _row_signature(row: dict[str, Any], cols: list[str]) -> str:
    payload = json.dumps([str(row.get(c, "")) for c in cols], ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _median_dcr(real_vecs: list[list[float]], synth_vecs: list[list[float]], max_sample: int = 200) -> float:
    if not real_vecs or not synth_vecs:
        return 0.0
    dim = len(real_vecs[0])
    if dim == 0:
        return 0.0
    mins = [min(r[j] for r in real_vecs) for j in range(dim)]
    spans = [max((max(r[j] for r in real_vecs) - mins[j]), 1e-9) for j in range(dim)]
    rn = [[(r[j] - mins[j]) / spans[j] for j in range(dim)] for r in real_vecs[:max_sample]]
    sn = [[(s[j] - mins[j]) / spans[j] for j in range(dim)] for s in synth_vecs[:max_sample]]
    dists = []
    for sv in sn:
        best = min(math.sqrt(sum((sv[j] - rv[j]) ** 2 for j in range(dim))) for rv in rn)
        dists.append(best)
    dists.sort()
    return dists[len(dists) // 2]


def audit_tables(
    real_tables: dict[str, list[dict[str, Any]]],
    synth_tables: dict[str, list[dict[str, Any]]],
    schema_info: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute exact-row leakage, PII token leakage, DCR, KS/TVD fidelity, correlation preservation, and FK integrity."""
    info = schema_info or detect_schema_and_relationships(real_tables)
    t_schemas = info["tables"]

    total_synth_rows = 0
    exact_row_leaks = 0
    total_pii_tokens = 0
    pii_token_leaks = 0
    fidelity_scores: list[float] = []
    corr_errors: list[float] = []
    dcr_medians: list[float] = []
    table_reports: dict[str, Any] = {}

    for tname, real_rows in real_tables.items():
        synth_rows = synth_tables.get(tname, [])
        if not real_rows or not synth_rows:
            continue
        cols = [c["name"] for c in t_schemas[tname]["columns"]]
        total_synth_rows += len(synth_rows)

        # 1) Exact row leakage
        real_sigs = {_row_signature(r, cols) for r in real_rows}
        row_leaks = sum(1 for r in synth_rows if _row_signature(r, cols) in real_sigs)
        exact_row_leaks += row_leaks

        # 2) PII token leakage
        t_pii_total = 0
        t_pii_leaks = 0
        for cp in t_schemas[tname]["columns"]:
            if not cp["is_pii"]:
                continue
            cn = cp["name"]
            real_toks = {
                str(r.get(cn)).strip().lower()
                for r in real_rows
                if r.get(cn) is not None and str(r.get(cn)).strip() != ""
            }
            synth_toks = [
                str(r.get(cn)).strip().lower()
                for r in synth_rows
                if r.get(cn) is not None and str(r.get(cn)).strip() != ""
            ]
            t_pii_total += len(synth_toks)
            t_pii_leaks += sum(1 for tok in synth_toks if tok in real_toks)
        total_pii_tokens += t_pii_total
        pii_token_leaks += t_pii_leaks

        # 3) Statistical fidelity (KS for numeric, TVD for categorical)
        col_fidelity: dict[str, float] = {}
        num_cols = []
        for cp in t_schemas[tname]["columns"]:
            if cp.get("strategy") in {"keep_fk", "synthetic_id", "drop", "hash"}:
                continue
            cn = cp["name"]
            if cp["detected_type"] == "numeric":
                ra = [float(r[cn]) for r in real_rows if r.get(cn) is not None and str(r.get(cn)).strip() != ""]
                sb = [float(r[cn]) for r in synth_rows if r.get(cn) is not None and str(r.get(cn)).strip() != ""]
                if ra and sb:
                    ks = _ks_statistic(ra, sb)
                    score = round((1.0 - ks) * 100.0, 2)
                    col_fidelity[cn] = score
                    fidelity_scores.append(score)
                    num_cols.append(cn)
            elif cp["detected_type"] in {"categorical", "boolean"}:
                ra_s = [str(r.get(cn, "")) for r in real_rows]
                sb_s = [str(r.get(cn, "")) for r in synth_rows]
                tvd = _tvd(ra_s, sb_s)
                score = round((1.0 - tvd) * 100.0, 2)
                col_fidelity[cn] = score
                fidelity_scores.append(score)

        # 4) Correlation matrix preservation & DCR
        real_corr: dict[str, float] = {}
        synth_corr: dict[str, float] = {}
        if len(num_cols) >= 2:
            r_vecs = []
            s_vecs = []
            r_cols_vals: dict[str, list[float]] = {c: [] for c in num_cols}
            s_cols_vals: dict[str, list[float]] = {c: [] for c in num_cols}
            for r in real_rows:
                vals = []
                ok = True
                for c in num_cols:
                    v = r.get(c)
                    if v is None or str(v).strip() == "":
                        ok = False
                        break
                    vals.append(float(v))
                if ok:
                    r_vecs.append(vals)
                    for c, v in zip(num_cols, vals):
                        r_cols_vals[c].append(v)
            for s in synth_rows:
                vals = []
                ok = True
                for c in num_cols:
                    v = s.get(c)
                    if v is None or str(v).strip() == "":
                        ok = False
                        break
                    vals.append(float(v))
                if ok:
                    s_vecs.append(vals)
                    for c, v in zip(num_cols, vals):
                        s_cols_vals[c].append(v)
            if r_vecs and s_vecs:
                dcr_medians.append(_median_dcr(r_vecs, s_vecs))
                for i in range(len(num_cols)):
                    for j in range(i + 1, len(num_cols)):
                        c1, c2 = num_cols[i], num_cols[j]
                        rc = _pearson(r_cols_vals[c1], r_cols_vals[c2])
                        sc = _pearson(s_cols_vals[c1], s_cols_vals[c2])
                        key = f"{c1}__{c2}"
                        real_corr[key] = round(rc, 3)
                        synth_corr[key] = round(sc, 3)
                        corr_errors.append(abs(rc - sc))

        table_reports[tname] = {
            "real_rows": len(real_rows),
            "synth_rows": len(synth_rows),
            "exact_row_leaks": row_leaks,
            "pii_token_leaks": t_pii_leaks,
            "column_fidelity": col_fidelity,
            "real_correlations": real_corr,
            "synth_correlations": synth_corr,
        }

    # 5) Referential integrity across discovered FK links
    fk_total = 0
    fk_valid = 0
    for rel in info["relationships"]:
        ct, cc = rel["child_table"], rel["child_column"]
        pt, pc = rel["parent_table"], rel["parent_column"]
        valid_pks = {str(r.get(pc)) for r in synth_tables.get(pt, []) if r.get(pc) is not None}
        for r in synth_tables.get(ct, []):
            fk_total += 1
            if str(r.get(cc)) in valid_pks:
                fk_valid += 1

    exact_leak_pct = round(100.0 * exact_row_leaks / max(total_synth_rows, 1), 3)
    pii_leak_pct = round(100.0 * pii_token_leaks / max(total_pii_tokens, 1), 3) if total_pii_tokens else 0.0
    stat_fidelity_pct = round(sum(fidelity_scores) / max(len(fidelity_scores), 1), 2) if fidelity_scores else 100.0
    corr_pres_pct = round((1.0 - (sum(corr_errors) / max(len(corr_errors), 1))) * 100.0, 2) if corr_errors else 100.0
    fk_integrity_pct = round(100.0 * fk_valid / max(fk_total, 1), 2) if fk_total else 100.0
    dcr_med = round(sum(dcr_medians) / max(len(dcr_medians), 1), 4) if dcr_medians else 0.0

    return {
        "summary": {
            "exact_row_leakage_pct": exact_leak_pct,
            "pii_token_leakage_pct": pii_leak_pct,
            "statistical_fidelity_pct": stat_fidelity_pct,
            "correlation_preservation_pct": corr_pres_pct,
            "fk_integrity_pct": fk_integrity_pct,
            "median_dcr": dcr_med,
            "total_synth_rows": total_synth_rows,
            "pass_privacy": exact_leak_pct == 0.0 and pii_leak_pct == 0.0,
            "pass_integrity": fk_integrity_pct == 100.0,
        },
        "tables": table_reports,
    }
