"""Rank Gaussian Copula multi-table relational synthesizer (zero external deps)."""

from __future__ import annotations

import hashlib
import math
import random
from datetime import date, timedelta
from typing import Any

from .pii import detect_schema_and_relationships

FIRST_NAMES = [
    "Lukas", "Sofia", "Mateo", "Hannah", "Arjun", "Claire", "Yuki", "David",
    "Amira", "Noah", "Elena", "Tomas", "Priya", "Owen", "Nadia", "Leo",
    "Freya", "Hugo", "Maya", "Rafael", "Ines", "Victor", "Aisha", "Daniel",
    "Klara", "Sora", "Marco", "Tessa", "Kofi", "Laura", "Anton", "Camila",
]
LAST_NAMES = [
    "Lindqvist", "Moreau", "Patel", "Okafor", "Kowalski", "Nakamura", "Bauer",
    "Castillo", "Haddad", "Jensen", "Santos", "Dubois", "Novak", "Rossi",
    "Bergstrom", "Mercer", "Alvarez", "Takahashi", "Vogel", "Reyes", "Kerr",
    "Sato", "Houghton", "Ferro", "Mendez", "Lind", "Boyle", "Ibarra",
]
SYNTH_DOMAINS = ["example.invalid", "synthmail.test", "localtwin.example", "fakebox.invalid"]
STREETS = ["Oakridge Ave", "Harbor Rd", "Maple Lane", "Cedar Way", "Birch Blvd", "Elm Court"]
CITIES = ["Northbridge", "Westport", "Riverdale", "Fairview", "Clearwater", "Highland"]
COUNTRIES = ["DE", "FR", "NL", "ES", "IT", "BE"]


def norm_cdf(x: float) -> float:
    return 0.5 * (1.0 + math.erf(x / math.sqrt(2.0)))


def norm_inv(p: float) -> float:
    """Acklam's rational approximation for standard normal inverse CDF."""
    p = min(max(p, 1e-6), 1.0 - 1e-6)
    a = (-3.969683028665376e01, 2.209460984245205e02, -2.759285104469687e02,
         1.383577518672690e02, -3.066479806614716e01, 2.506628277459239e00)
    b = (-5.447609879822406e01, 1.615858368580409e02, -1.556989798598866e02,
         6.680131188771972e01, -1.328068155288572e01)
    c = (-7.784894002430293e-03, -3.223964580411365e-01, -2.400758277161838e00,
         -2.549732539343734e00, 4.374664141464968e00, 2.938163982698783e00)
    d = (7.784695709041462e-03, 3.224671290700398e-01, 2.445134137142996e00,
         3.754408661907416e00)
    plow = 0.02425
    phigh = 1.0 - plow
    if p < plow:
        q = math.sqrt(-2.0 * math.log(p))
        return (((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5]) / (
            (((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1.0
        )
    if p <= phigh:
        q = p - 0.5
        r = q * q
        return (((((a[0] * r + a[1]) * r + a[2]) * r + a[3]) * r + a[4]) * r + a[5]) * q / (
            ((((b[0] * r + b[1]) * r + b[2]) * r + b[3]) * r + b[4]) * r + 1.0
        )
    q = math.sqrt(-2.0 * math.log(1.0 - p))
    return -(((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5]) / (
        (((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1.0
    )


def _cholesky(mat: list[list[float]]) -> list[list[float]]:
    n = len(mat)
    L = [[0.0] * n for _ in range(n)]
    for i in range(n):
        for j in range(i + 1):
            s = sum(L[i][k] * L[j][k] for k in range(j))
            if i == j:
                val = mat[i][i] - s
                L[i][j] = math.sqrt(max(val, 1e-6))
            else:
                L[i][j] = (mat[i][j] - s) / L[j][j]
    return L


def _pearson(xs: list[float], ys: list[float]) -> float:
    n = len(xs)
    if n < 2:
        return 0.0
    mx = sum(xs) / n
    my = sum(ys) / n
    num = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    dx = math.sqrt(sum((x - mx) ** 2 for x in xs))
    dy = math.sqrt(sum((y - my) ** 2 for y in ys))
    if dx == 0.0 or dy == 0.0:
        return 0.0
    return max(-1.0, min(1.0, num / (dx * dy)))


def _ranks(vals: list[float]) -> list[float]:
    n = len(vals)
    indexed = sorted(range(n), key=lambda i: vals[i])
    ranks = [0.0] * n
    i = 0
    while i < n:
        j = i
        while j + 1 < n and vals[indexed[j + 1]] == vals[indexed[i]]:
            j += 1
        avg_r = (i + j) / 2.0 + 1.0
        for k in range(i, j + 1):
            ranks[indexed[k]] = avg_r
        i = j + 1
    return ranks


def _sample_quantile(sorted_vals: list[float], u: float) -> float:
    n = len(sorted_vals)
    if n == 0:
        return 0.0
    if n == 1:
        return sorted_vals[0]
    pos = min(max(u, 0.0), 1.0) * (n - 1)
    lo = int(math.floor(pos))
    hi = min(lo + 1, n - 1)
    frac = pos - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


def _gen_fake_pii(
    pii_type: str,
    idx: int,
    rng: random.Random,
    forbidden: set[str],
    prefix: str = "SYN",
) -> str:
    for attempt in range(40):
        salt = attempt + idx
        if pii_type == "email":
            fn = rng.choice(FIRST_NAMES).lower()
            ln = rng.choice(LAST_NAMES).lower()
            dom = rng.choice(SYNTH_DOMAINS)
            cand = f"{fn}.{ln}{salt:03d}@{dom}"
        elif pii_type == "full_name":
            cand = f"{rng.choice(FIRST_NAMES)} {rng.choice(LAST_NAMES)}"
        elif pii_type == "phone":
            cand = f"+1-555-{rng.randint(100, 999):03d}-{rng.randint(1000, 9999):04d}"
        elif pii_type == "iban":
            cc = rng.choice(COUNTRIES)
            cand = f"{cc}{rng.randint(10, 99):02d}0000{rng.randint(1000000000, 9999999999)}{rng.randint(1000, 9999)}"
        elif pii_type == "credit_card":
            # Reserved non-issuing test prefix
            cand = f"4000-0000-{rng.randint(1000, 9999):04d}-{rng.randint(1000, 9999):04d}"
        elif pii_type == "ssn_dni":
            cand = f"9{rng.randint(10, 99):02d}-00-{rng.randint(1000, 9999):04d}"
        elif pii_type == "ipv4":
            # RFC 5737 documentation ranges
            cand = f"198.51.100.{rng.randint(1, 254)}"
        elif pii_type == "address":
            cand = f"{rng.randint(10, 999)} {rng.choice(STREETS)}, {rng.choice(CITIES)}"
        else:
            cand = f"{prefix}-{salt:05d}"
        if cand.lower() not in forbidden:
            return cand
    return f"{prefix}_{idx}_{rng.randint(10000, 99999)}"


def _synthesize_single_table(
    tname: str,
    rows: list[dict[str, Any]],
    t_schema: dict[str, Any],
    n_synth: int,
    rng: random.Random,
    pk_map: dict[str, list[str]],
    parent_pk_lists: dict[tuple[str, str], list[str]],
) -> list[dict[str, Any]]:
    col_profiles = t_schema["columns"]
    pk_col = t_schema["primary_key"]
    fk_lookup = {fk["column"]: (fk["parent_table"], fk["parent_column"]) for fk in t_schema["foreign_keys"]}

    if not rows or n_synth <= 0:
        return []

    # Prepare numeric columns for joint Rank Gaussian Copula
    num_cols = [cp for cp in col_profiles if cp["strategy"] == "gaussian_copula"]
    copula_values: dict[str, list[float | None]] = {}
    if num_cols:
        sorted_by_col: dict[str, list[float]] = {}
        z_cols: list[list[float]] = []
        for cp in num_cols:
            cn = cp["name"]
            raw_vals = [r.get(cn) for r in rows]
            parsed = [float(v) for v in raw_vals if v is not None and str(v).strip() != ""]
            sorted_by_col[cn] = sorted(parsed) if parsed else [0.0]
            # Fill missing with median only for correlation estimation
            median = sorted_by_col[cn][len(sorted_by_col[cn]) // 2]
            filled = [
                float(v) if (v is not None and str(v).strip() != "") else median
                for v in raw_vals
            ]
            rs = _ranks(filled)
            n = len(rs)
            z = [norm_inv(r / (n + 1.0)) for r in rs]
            z_cols.append(z)

        d = len(num_cols)
        R = [[1.0 if i == j else _pearson(z_cols[i], z_cols[j]) for j in range(d)] for i in range(d)]
        # Small diagonal ridge ensures positive-definiteness
        for i in range(d):
            R[i][i] = 1.0005
        L = _cholesky(R)

        for cp in num_cols:
            copula_values[cp["name"]] = []
        for _ in range(n_synth):
            eps = [rng.gauss(0.0, 1.0) for _ in range(d)]
            for i, cp in enumerate(num_cols):
                cn = cp["name"]
                if rng.random() < cp["null_rate"]:
                    copula_values[cn].append(None)
                    continue
                z_val = sum(L[i][k] * eps[k] for k in range(i + 1))
                u = norm_cdf(z_val)
                val = _sample_quantile(sorted_by_col[cn], u)
                if cp["is_int"]:
                    copula_values[cn].append(int(round(val)))
                elif abs(val) > 0 and abs(val) < 0.01:
                    copula_values[cn].append(float(f"{val:.6g}"))
                else:
                    copula_values[cn].append(round(val, 2))

    # Build real forbidden sets for PII, free-text, ambiguous & high-cardinality token cols
    forbidden_by_col: dict[str, set[str]] = {}
    for cp in col_profiles:
        if (
            cp.get("is_pii")
            or cp.get("is_sensitive_text")
            or cp["strategy"] in {"synthetic_pii", "redact_free_text", "synthetic_token", "pseudonym_category"}
        ):
            cn = cp["name"]
            forbidden_by_col[cn] = {
                str(r.get(cn)).strip().lower()
                for r in rows
                if r.get(cn) is not None and str(r.get(cn)).strip() != ""
            }

    # Build bijective 1:1 pseudonym mappings for `pseudonym_category` (preserves frequencies, 0% reuse!)
    pseudo_maps: dict[str, dict[str, str]] = {}
    for cp in col_profiles:
        if cp["strategy"] != "pseudonym_category":
            continue
        cn = cp["name"]
        uniques = sorted(
            {str(r.get(cn)).strip() for r in rows if r.get(cn) is not None and str(r.get(cn)).strip() != ""}
        )
        forb = set(forbidden_by_col.get(cn, set()))
        used_synth: set[str] = set()
        mapping: dict[str, str] = {}
        col_tag = "".join(ch for ch in cn.upper() if ch.isalpha())[:6] or "COL"
        for k_idx, orig in enumerate(uniques, start=1):
            if cp["detected_type"] in {"suspected_person_name", "full_name"}:
                cand = ""
                for attempt in range(80):
                    cand_try = f"{rng.choice(FIRST_NAMES)} {rng.choice(LAST_NAMES)}"
                    if attempt >= 40:
                        cand_try = f"{cand_try} {k_idx}"
                    if cand_try.lower() not in forb and cand_try.lower() not in used_synth:
                        cand = cand_try
                        break
                if not cand:
                    cand = f"Synthetic Person {k_idx:03d}"
            else:
                cand = f"CAT_{col_tag}_{k_idx:02d}"
                bump = 0
                while (cand.lower() in forb or cand.lower() in used_synth) and bump < 99:
                    bump += 1
                    cand = f"CAT_{col_tag}_{k_idx:02d}_{bump}"
            used_synth.add(cand.lower())
            mapping[orig] = cand
        pseudo_maps[cn] = mapping

    # Precompute categorical pools & date ranges
    cat_pools: dict[str, list[Any]] = {}
    date_ranges: dict[str, tuple[date, int]] = {}
    for cp in col_profiles:
        cn = cp["name"]
        if cp["strategy"] in {"empirical_category", "pseudonym_category"}:
            pool = [r.get(cn) for r in rows if r.get(cn) is not None and str(r.get(cn)).strip() != ""]
            cat_pools[cn] = pool or [""]
        elif cp["strategy"] == "empirical_date":
            ds: list[date] = []
            for r in rows:
                s = str(r.get(cn) or "").strip()[:10]
                try:
                    ds.append(date.fromisoformat(s))
                except ValueError:
                    pass
            if ds:
                d_min, d_max = min(ds), max(ds)
                date_ranges[cn] = (d_min, max((d_max - d_min).days, 1))
            else:
                date_ranges[cn] = (date(2025, 1, 1), 365)

    synth_rows: list[dict[str, Any]] = []
    new_pks: list[str] = []
    prefix = "".join(ch for ch in tname.upper() if ch.isalpha())[:3] or "SYN"

    for idx in range(n_synth):
        out_row: dict[str, Any] = {}
        for cp in col_profiles:
            cn = cp["name"]
            strat = cp["strategy"]
            if strat == "drop":
                continue
            if cn == pk_col:
                pk_val = f"{prefix}-{idx + 1:05d}"
                new_pks.append(pk_val)
                out_row[cn] = pk_val
            elif cn in fk_lookup:
                parent_table, parent_col = fk_lookup[cn]
                pool = parent_pk_lists.get((parent_table, parent_col), [])
                out_row[cn] = rng.choice(pool) if pool else f"{prefix}-{idx + 1:05d}"
            elif strat == "gaussian_copula":
                out_row[cn] = copula_values[cn][idx]
            elif strat == "synthetic_pii":
                out_row[cn] = (
                    None
                    if rng.random() < cp["null_rate"]
                    else _gen_fake_pii(cp["detected_type"], idx + 1, rng, forbidden_by_col.get(cn, set()), prefix)
                )
            elif strat == "redact_free_text":
                if rng.random() < cp["null_rate"]:
                    out_row[cn] = None
                else:
                    src_sample = str(rows[idx % len(rows)].get(cn) or "")
                    wc = max(3, min(20, len(src_sample.split()) or 5))
                    forb = forbidden_by_col.get(cn, set())
                    cand = f"Synthetic note #{idx + 1:05d} (redacted text, {wc} tokens)"
                    bump = 0
                    while cand.lower() in forb and bump < 50:
                        bump += 1
                        cand = f"Synthetic note #{idx + 1:05d}-{bump} (redacted text, {wc} tokens)"
                    out_row[cn] = cand
            elif strat == "synthetic_token":
                if rng.random() < cp["null_rate"]:
                    out_row[cn] = None
                else:
                    col_tag = "".join(ch for ch in cn.upper() if ch.isalpha())[:4] or "COL"
                    forb = forbidden_by_col.get(cn, set())
                    cand = f"TOK-{col_tag}-{idx + 1:05d}"
                    bump = 0
                    while cand.lower() in forb and bump < 50:
                        bump += 1
                        cand = f"TOK-{col_tag}-{idx + 1:05d}-{bump}"
                    out_row[cn] = cand
            elif strat == "pseudonym_category":
                if rng.random() < cp["null_rate"]:
                    out_row[cn] = None
                else:
                    orig_val = str(rng.choice(cat_pools[cn])).strip()
                    out_row[cn] = pseudo_maps[cn].get(orig_val, f"CAT_{idx + 1:05d}")
            elif strat == "synthetic_id":
                out_row[cn] = f"{prefix}-ID-{idx + 1:05d}"
            elif strat == "hash":
                raw_val = str(rows[idx % len(rows)].get(cn) or "")
                out_row[cn] = hashlib.sha256(f"{raw_val}:{rng.randint(0, 999999)}".encode()).hexdigest()[:16]
            elif strat == "empirical_date":
                if rng.random() < cp["null_rate"]:
                    out_row[cn] = None
                else:
                    d_min, span = date_ranges[cn]
                    out_row[cn] = (d_min + timedelta(days=rng.randint(0, span))).isoformat()
            else:
                if rng.random() < cp["null_rate"]:
                    out_row[cn] = None
                else:
                    out_row[cn] = rng.choice(cat_pools[cn])
        synth_rows.append(out_row)

    if pk_col:
        pk_map[tname] = new_pks
        parent_pk_lists[(tname, pk_col)] = new_pks
    return synth_rows


def synthesize_tables(
    tables: dict[str, list[dict[str, Any]]],
    *,
    scale: float = 1.0,
    seed: int = 42,
    schema_info: dict[str, Any] | None = None,
    privacy_mode: str = "strict",
    allow_verbatim_columns: set[str] | None = None,
) -> tuple[dict[str, list[dict[str, Any]]], dict[str, Any]]:
    """Synthesize a relational multi-table dataset with Rank Gaussian Copula & 100% FK integrity."""
    rng = random.Random(seed)
    info = schema_info or detect_schema_and_relationships(
        tables,
        privacy_mode=privacy_mode,
        allow_verbatim_columns=allow_verbatim_columns,
    )
    t_schemas = info["tables"]

    # Topological order: parents before children
    deps: dict[str, set[str]] = {
        t: {fk["parent_table"] for fk in t_schemas[t]["foreign_keys"]}
        for t in tables
    }
    ordered: list[str] = []
    remaining = list(tables.keys())
    while remaining:
        progressed = False
        for t in list(remaining):
            if deps[t] <= set(ordered):
                ordered.append(t)
                remaining.remove(t)
                progressed = True
        if not progressed:
            ordered.extend(remaining)
            break

    pk_map: dict[str, list[str]] = {}
    parent_pk_lists: dict[tuple[str, str], list[str]] = {}
    synth_tables: dict[str, list[dict[str, Any]]] = {}

    for tname in ordered:
        n_synth = max(1, int(round(len(tables[tname]) * scale))) if tables[tname] else 0
        synth_tables[tname] = _synthesize_single_table(
            tname,
            tables[tname],
            t_schemas[tname],
            n_synth,
            rng,
            pk_map,
            parent_pk_lists,
        )

    # Second-pass FK repair for cyclic/mutual FK schemas where a child was generated before its parent
    for rel in info["relationships"]:
        ct, cc = rel["child_table"], rel["child_column"]
        pt, pc = rel["parent_table"], rel["parent_column"]
        valid_pool = parent_pk_lists.get((pt, pc), [])
        if not valid_pool or ct not in synth_tables:
            continue
        valid_set = set(valid_pool)
        for row in synth_tables[ct]:
            if str(row.get(cc, "")) not in valid_set:
                row[cc] = rng.choice(valid_pool)
    return synth_tables, info
