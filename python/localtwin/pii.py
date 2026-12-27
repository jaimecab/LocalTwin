"""PII detector & multi-table PK/FK relationship discovery (pure Python stdlib)."""

from __future__ import annotations

import re
from typing import Any

EMAIL_RE = re.compile(r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$")
IPV4_RE = re.compile(r"^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$")
IBAN_RE = re.compile(r"^[A-Z]{2}\d{2}[A-Z0-9]{10,30}$")
CREDIT_CARD_RE = re.compile(r"^(?:\d[ \-]?){13,19}$")
SSN_DNI_RE = re.compile(r"^(?:\d{3}-\d{2}-\d{4}|\d{8}[A-Z]|[XYZ]\d{7}[A-Z])$", re.IGNORECASE)
PHONE_RE = re.compile(r"^\+?\d[\d\s\-()]{6,18}\d$")
ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:[T\s]\d{2}:\d{2}(?::\d{2})?)?")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)

PII_TYPES = {"email", "phone", "iban", "credit_card", "ssn_dni", "ipv4", "full_name", "address"}

NAME_HINTS = ("full_name", "fullname", "first_name", "last_name", "patient_name", "employee_name", "customer_name", "name")
ADDRESS_HINTS = ("address", "street", "postal", "zip_code", "home_addr")
SSN_HINTS = ("ssn", "dni", "nie", "nif", "national_id", "tax_id", "passport")
PHONE_HINTS = ("phone", "mobile", "tel", "cell")
EMAIL_HINTS = ("email", "e_mail", "mail")
IBAN_HINTS = ("iban", "bank_account", "routing")
CC_HINTS = ("card_number", "credit_card", "cc_num", "pan")
BOOL_TOKENS = {"true", "false", "yes", "no", "1", "0"}


def _is_number(val: str) -> bool:
    try:
        float(val)
        return True
    except ValueError:
        return False


def _match_ratio(vals: list[str], pattern: re.Pattern[str]) -> float:
    if not vals:
        return 0.0
    hits = sum(1 for v in vals if pattern.match(v.strip()))
    return hits / len(vals)


def classify_column(name: str, raw_values: list[Any]) -> dict[str, Any]:
    non_null = [str(v).strip() for v in raw_values if v is not None and str(v).strip() != ""]
    total = max(len(raw_values), 1)
    null_rate = 1.0 - (len(non_null) / total)
    sample = non_null[:200]
    low_name = name.lower()
    distinct_ratio = len(set(non_null)) / max(len(non_null), 1)
    is_unique = len(non_null) > 0 and len(set(non_null)) == len(non_null)

    detected_type = "categorical"
    confidence = 0.75
    strategy = "empirical_category"

    if not sample:
        return {
            "name": name,
            "detected_type": "categorical",
            "is_pii": False,
            "confidence": 0.5,
            "null_rate": 1.0,
            "distinct_count": 0,
            "is_unique": False,
            "is_int": False,
            "strategy": "empirical_category",
        }

    # Check high-precision regexes first
    if _match_ratio(sample, EMAIL_RE) >= 0.7 or any(h in low_name for h in EMAIL_HINTS):
        if _match_ratio(sample, EMAIL_RE) >= 0.5:
            detected_type, confidence, strategy = "email", max(0.95, _match_ratio(sample, EMAIL_RE)), "synthetic_pii"
    if detected_type == "categorical" and _match_ratio(sample, IPV4_RE) >= 0.7:
        detected_type, confidence, strategy = "ipv4", _match_ratio(sample, IPV4_RE), "synthetic_pii"
    if detected_type == "categorical" and (
        _match_ratio([s.replace(" ", "") for s in sample], IBAN_RE) >= 0.7
        or any(h in low_name for h in IBAN_HINTS)
    ):
        if _match_ratio([s.replace(" ", "") for s in sample], IBAN_RE) >= 0.5:
            detected_type, confidence, strategy = "iban", 0.96, "synthetic_pii"
    if detected_type == "categorical" and (
        _match_ratio(sample, CREDIT_CARD_RE) >= 0.7 and any(h in low_name for h in CC_HINTS)
    ):
        detected_type, confidence, strategy = "credit_card", 0.95, "synthetic_pii"
    if detected_type == "categorical" and (
        _match_ratio(sample, SSN_DNI_RE) >= 0.65 or any(h in low_name for h in SSN_HINTS)
    ):
        if _match_ratio(sample, SSN_DNI_RE) >= 0.5:
            detected_type, confidence, strategy = "ssn_dni", 0.95, "synthetic_pii"
    if detected_type == "categorical" and _match_ratio(sample, UUID_RE) >= 0.8:
        detected_type, confidence, strategy = "uuid_id", 0.99, "synthetic_id"
    if detected_type == "categorical" and _match_ratio(sample, ISO_DATE_RE) >= 0.75:
        detected_type, confidence, strategy = "date", _match_ratio(sample, ISO_DATE_RE), "empirical_date"
    if detected_type == "categorical" and (
        _match_ratio(sample, PHONE_RE) >= 0.7
        and "date" not in low_name and "dob" not in low_name
        and (any(h in low_name for h in PHONE_HINTS) or any("+" in s or s.count("-") >= 2 for s in sample[:10]))
    ):
        detected_type, confidence, strategy = "phone", _match_ratio(sample, PHONE_RE), "synthetic_pii"
    if detected_type == "categorical" and low_name in NAME_HINTS or (
        detected_type == "categorical"
        and any(low_name.endswith(h) for h in ("_name", "fullname"))
        and "company" not in low_name
        and "clinic" not in low_name
        and "product" not in low_name
        and distinct_ratio > 0.4
    ):
        detected_type, confidence, strategy = "full_name", 0.88, "synthetic_pii"
    if detected_type == "categorical" and any(h in low_name for h in ADDRESS_HINTS):
        detected_type, confidence, strategy = "address", 0.85, "synthetic_pii"

    # Boolean check
    if detected_type == "categorical" and all(s.lower() in BOOL_TOKENS for s in sample) and len(set(s.lower() for s in sample)) <= 2:
        if any(s.lower() in {"true", "false", "yes", "no"} for s in sample):
            detected_type, confidence, strategy = "boolean", 0.98, "empirical_category"

    # Numeric check (not IDs)
    is_int = False
    if detected_type == "categorical" and not low_name.endswith("_id") and low_name != "id":
        num_hits = sum(1 for s in sample if _is_number(s))
        if num_hits / len(sample) >= 0.9:
            detected_type = "numeric"
            confidence = num_hits / len(sample)
            strategy = "gaussian_copula"
            is_int = all(float(s).is_integer() and "." not in s for s in sample)

    # Generic ID detection
    if detected_type == "categorical" and (low_name.endswith("_id") or low_name == "id") and distinct_ratio >= 0.3:
        detected_type = "uuid_id"
        confidence = 0.95
        strategy = "synthetic_id"

    return {
        "name": name,
        "detected_type": detected_type,
        "is_pii": detected_type in PII_TYPES,
        "confidence": round(confidence, 3),
        "null_rate": round(null_rate, 4),
        "distinct_count": len(set(non_null)),
        "is_unique": is_unique,
        "is_int": is_int,
        "strategy": strategy,
    }


def detect_schema_and_relationships(
    tables: dict[str, list[dict[str, Any]]],
) -> dict[str, Any]:
    """Classify every column and automatically discover multi-table PK/FK links."""
    schemas: dict[str, dict[str, Any]] = {}
    pk_candidates: dict[str, tuple[str, set[str]]] = {}  # col_name -> (parent_table, values)

    for tname, rows in tables.items():
        cols = list(rows[0].keys()) if rows else []
        col_profiles = [classify_column(c, [r.get(c) for r in rows]) for c in cols]
        pk_col: str | None = None
        for cp in col_profiles:
            cn = cp["name"]
            if cp["is_unique"] and (cn.lower().endswith("_id") or cn.lower() == "id"):
                pk_col = cn
                pk_candidates[cn] = (tname, {str(r.get(cn)) for r in rows if r.get(cn) is not None})
                break
        schemas[tname] = {
            "row_count": len(rows),
            "primary_key": pk_col,
            "columns": col_profiles,
            "foreign_keys": [],
        }

    # Discover child FK -> parent PK links by exact column name & value subset overlap
    relationships: list[dict[str, str]] = []
    for tname, rows in tables.items():
        if not rows:
            continue
        for cp in schemas[tname]["columns"]:
            cn = cp["name"]
            if cn == schemas[tname]["primary_key"]:
                continue
            if cn not in pk_candidates:
                continue
            parent_table, parent_vals = pk_candidates[cn]
            if parent_table == tname or not parent_vals:
                continue
            child_vals = [str(r.get(cn)) for r in rows if r.get(cn) is not None and str(r.get(cn)) != ""]
            if not child_vals:
                continue
            overlap = sum(1 for v in child_vals if v in parent_vals) / len(child_vals)
            if overlap >= 0.8:
                cp["strategy"] = "keep_fk"
                cp["fk_target"] = f"{parent_table}.{cn}"
                fk_info = {"column": cn, "parent_table": parent_table, "parent_column": cn}
                schemas[tname]["foreign_keys"].append(fk_info)
                relationships.append(
                    {
                        "child_table": tname,
                        "child_column": cn,
                        "parent_table": parent_table,
                        "parent_column": cn,
                    }
                )

    return {"tables": schemas, "relationships": relationships}
