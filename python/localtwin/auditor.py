"""Independent heuristic privacy & statistical fidelity audit engine (zero external deps).

NOTE: This is NOT formal (epsilon, delta)-differential privacy. It performs independent,
content-driven detection of exact-row overlap, full-cell and embedded PII token reuse,
low- or high-cardinality suspected person-name reuse, unreviewed verbatim string copying,
KS/TVD statistical fidelity, Pearson correlation preservation, median DCR, and FK integrity.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import unicodedata
from typing import Any

_ZW_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]")
_WS_RE = re.compile(r"\s+")


def _norm_cmp(val: Any) -> str:
    """Normalize Unicode (NFKC), strip zero-width chars, collapse whitespace & lowercase for leakage comparison."""
    s = unicodedata.normalize("NFKC", str(val or ""))
    s = _ZW_RE.sub("", s)
    return _WS_RE.sub(" ", s).strip().lower()

from .copula import _pearson
from .pii import (
    detect_schema_and_relationships,
    extract_embedded_pii_tokens,
    is_safe_categorical_header,
    is_safe_short_code,
    looks_like_person_name_or_entity,
)


def _ks_statistic(a: list[float], b: list[float]) -> float:
    """Exact two-sample Kolmogorov-Smirnov statistic with proper tied-value handling."""
    if not a or not b:
        return 0.0
    sa = sorted(a)
    sb = sorted(b)
    na, nb = len(sa), len(sb)
    ia = ib = 0
    max_d = 0.0
    while ia < na or ib < nb:
        if ia < na and (ib >= nb or sa[ia] < sb[ib]):
            x = sa[ia]
        elif ib < nb and (ia >= na or sb[ib] < sa[ia]):
            x = sb[ib]
        else:
            x = sa[ia]
        while ia < na and sa[ia] <= x:
            ia += 1
        while ib < nb and sb[ib] <= x:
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


def _sorted_freq_tvd(a: list[str], b: list[str]) -> float:
    """TVD over sorted normalized frequency vectors (evaluates 1:1 pseudonymized distributions)."""
    if not a or not b:
        return 0.0
    ca: dict[str, int] = {}
    cb: dict[str, int] = {}
    for x in a:
        ca[x] = ca.get(x, 0) + 1
    for x in b:
        cb[x] = cb.get(x, 0) + 1
    fa = sorted((v / len(a) for v in ca.values()), reverse=True)
    fb = sorted((v / len(b) for v in cb.values()), reverse=True)
    m = max(len(fa), len(fb))
    fa.extend([0.0] * (m - len(fa)))
    fb.extend([0.0] * (m - len(fb)))
    return 0.5 * sum(abs(x - y) for x, y in zip(fa, fb))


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
    *,
    allow_verbatim_columns: set[str] | None = None,
) -> dict[str, Any]:
    """Independently audit real vs synthetic tables — never trusts synthesizer labels blindly."""
    allow_set = {c.lower().strip() for c in (allow_verbatim_columns or set())}
    if schema_info and schema_info.get("allow_verbatim_columns"):
        allow_set.update(str(c).lower().strip() for c in schema_info["allow_verbatim_columns"])
    info = schema_info or detect_schema_and_relationships(real_tables, allow_verbatim_columns=allow_set)
    t_schemas = info["tables"]

    # Build global set of ALL embedded PII tokens present anywhere in real_tables
    global_real_embedded_pii: set[str] = set()
    for _tn, r_rows in real_tables.items():
        for r in r_rows:
            for val in r.values():
                if val is not None:
                    for tok in extract_embedded_pii_tokens(str(val)):
                        global_real_embedded_pii.add(tok)

    total_synth_rows = 0
    exact_row_leaks = 0
    total_pii_checks = 0
    pii_token_leaks = 0
    total_sensitive_text_cells = 0
    verbatim_text_reuses = 0
    total_suspected_entity_cells = 0
    suspected_entity_reuses = 0
    quasi_id_cols: list[str] = []
    unreviewed_verbatim_cols: list[str] = []
    ambiguous_protected_cols: list[str] = []
    warnings: list[str] = []
    fidelity_scores: list[float] = []
    corr_errors: list[float] = []
    dcr_medians: list[float] = []
    table_reports: dict[str, Any] = {}

    for tname, real_rows in real_tables.items():
        synth_rows = synth_tables.get(tname, [])
        if not real_rows or not synth_rows:
            continue
        t_cols = t_schemas[tname]["columns"]
        cols = [c["name"] for c in t_cols if c.get("strategy") != "drop"]
        total_synth_rows += len(synth_rows)

        for cp in t_cols:
            if cp.get("quasi_identifier"):
                quasi_id_cols.append(f"{tname}.{cp['name']}")

        # 1) Exact row leakage
        real_sigs = {_row_signature(r, cols) for r in real_rows}
        row_leaks = sum(1 for r in synth_rows if _row_signature(r, cols) in real_sigs)
        exact_row_leaks += row_leaks

        # 2) Independent per-column PII, suspected person-name & unreviewed verbatim audit
        t_pii_leaks = 0
        t_verbatim_reuses = 0
        t_entity_reuses = 0
        for cp in t_cols:
            if cp.get("strategy") == "drop":
                continue
            cn = cp["name"]
            full_key = f"{tname}.{cn}".lower()
            is_allowlisted = (cn.lower().strip() in allow_set) or (full_key in allow_set)

            r_vals = [str(r.get(cn)).strip() for r in real_rows if r.get(cn) is not None and str(r.get(cn)).strip() != ""]
            s_vals = [_norm_cmp(r.get(cn)) for r in synth_rows if r.get(cn) is not None and _norm_cmp(r.get(cn)) != ""]
            r_set = {_norm_cmp(v) for v in r_vals}
            r_unique = sorted(set(r_vals))

            # Independent content check (runs unconditionally regardless of header or cardinality >= 1!)
            is_string_col = (
                cp.get("detected_type") not in {"numeric", "boolean", "date", "uuid_id"}
                and cp.get("strategy") not in {"keep_fk", "synthetic_id"}
            )
            indep_person = False
            if is_string_col and r_unique and not is_allowlisted:
                indep_person, _ = looks_like_person_name_or_entity(r_unique)

            is_pii_col = bool(cp.get("is_pii")) or indep_person
            if is_pii_col and s_vals:
                total_pii_checks += len(s_vals)
                leaks = sum(1 for tok in s_vals if tok in r_set)
                t_pii_leaks += leaks
                pii_token_leaks += leaks
                if indep_person:
                    total_suspected_entity_cells += len(s_vals)
                    t_entity_reuses += leaks
                    suspected_entity_reuses += leaks

            if not is_string_col or not r_vals:
                continue

            r_avg_len = sum(len(v) for v in r_vals) / len(r_vals)
            r_dist_ratio = len(r_set) / len(r_vals)
            is_high_risk_text = (
                is_pii_col
                or cp.get("is_sensitive_text")
                or r_avg_len >= 28.0
                or (len(r_set) > 12 and r_dist_ratio >= 0.35)
            )
            if is_high_risk_text:
                total_sensitive_text_cells += len(s_vals)
                reuses = sum(1 for sv in s_vals if sv in r_set)
                t_verbatim_reuses += reuses
                verbatim_text_reuses += reuses

            # Track protected ambiguous cols vs unreviewed verbatim leakage!
            is_safe_col = is_allowlisted or is_safe_categorical_header(cn) or is_safe_short_code(r_unique)
            if cp.get("needs_review") and cp.get("strategy") == "pseudonym_category":
                ambiguous_protected_cols.append(f"{tname}.{cn}")
                if cp.get("review_reason"):
                    warnings.append(f"{tname}.{cn}: {cp['review_reason']}")
            if not is_safe_col and s_vals:
                overlap_count = sum(1 for sv in s_vals if sv in r_set)
                if overlap_count > 0:
                    unreviewed_verbatim_cols.append(f"{tname}.{cn}")
                    warnings.append(
                        f"CRITICAL: {tname}.{cn} reused {overlap_count}/{len(s_vals)} original string value(s) "
                        "without safe-enum classification or explicit allow_verbatim_columns approval."
                    )

        # Independent scan of ALL synthetic cells for leaked embedded PII tokens from ANY real column
        for r in synth_rows:
            for c in cols:
                val = r.get(c)
                if val is None:
                    continue
                found = extract_embedded_pii_tokens(str(val))
                if found:
                    total_pii_checks += len(found)
                    for tok in found:
                        if tok in global_real_embedded_pii:
                            t_pii_leaks += 1
                            pii_token_leaks += 1

        # 3) Statistical fidelity (KS for numeric, TVD for safe enums, sorted-freq TVD for pseudonym_category)
        col_fidelity: dict[str, float] = {}
        num_cols = []
        for cp in t_cols:
            if cp.get("strategy") in {"keep_fk", "synthetic_id", "drop", "hash", "redact_free_text", "synthetic_token", "synthetic_pii"}:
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
            elif cp.get("strategy") == "pseudonym_category":
                ra_s = [str(r.get(cn, "")) for r in real_rows]
                sb_s = [str(r.get(cn, "")) for r in synth_rows]
                tvd = _sorted_freq_tvd(ra_s, sb_s)
                score = round((1.0 - tvd) * 100.0, 2)
                col_fidelity[cn] = score
                fidelity_scores.append(score)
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
            "verbatim_text_reuses": t_verbatim_reuses,
            "suspected_entity_reuses": t_entity_reuses,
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
    pii_leak_pct = round(100.0 * pii_token_leaks / max(total_pii_checks, 1), 3) if total_pii_checks else 0.0
    verbatim_reuse_pct = round(100.0 * verbatim_text_reuses / max(total_sensitive_text_cells, 1), 3) if total_sensitive_text_cells else 0.0
    suspected_entity_reuse_pct = (
        round(100.0 * suspected_entity_reuses / max(total_suspected_entity_cells, 1), 3)
        if total_suspected_entity_cells
        else 0.0
    )
    stat_fidelity_pct = round(sum(fidelity_scores) / max(len(fidelity_scores), 1), 2) if fidelity_scores else 100.0
    corr_pres_pct = round((1.0 - (sum(corr_errors) / max(len(corr_errors), 1))) * 100.0, 2) if corr_errors else 100.0
    fk_integrity_pct = round(100.0 * fk_valid / max(fk_total, 1), 2) if fk_total else 100.0
    dcr_med = round(sum(dcr_medians) / max(len(dcr_medians), 1), 4) if dcr_medians else 0.0

    unreviewed_unique = sorted(set(unreviewed_verbatim_cols))
    protected_unique = sorted(set(ambiguous_protected_cols))

    return {
        "summary": {
            "exact_row_leakage_pct": exact_leak_pct,
            "pii_token_leakage_pct": pii_leak_pct,
            "verbatim_text_reuse_pct": verbatim_reuse_pct,
            "suspected_entity_reuse_pct": suspected_entity_reuse_pct,
            "statistical_fidelity_pct": stat_fidelity_pct,
            "correlation_preservation_pct": corr_pres_pct,
            "fk_integrity_pct": fk_integrity_pct,
            "median_dcr": dcr_med,
            "total_synth_rows": total_synth_rows,
            "quasi_identifier_columns": sorted(set(quasi_id_cols)),
            "unreviewed_verbatim_columns": unreviewed_unique,
            "ambiguous_columns_protected": protected_unique,
            "warnings": warnings,
            "pass_privacy": (
                exact_leak_pct == 0.0
                and pii_leak_pct == 0.0
                and verbatim_reuse_pct == 0.0
                and suspected_entity_reuse_pct == 0.0
                and len(unreviewed_unique) == 0
            ),
            "pass_integrity": fk_integrity_pct == 100.0,
            "formal_dp": False,
        },
        "tables": table_reports,
    }
