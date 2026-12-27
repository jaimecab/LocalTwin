"""PII detector, content-driven person/entity scanner & conservative classification (pure Python stdlib)."""

from __future__ import annotations

import re
from typing import Any

# Full-cell anchored patterns
EMAIL_RE = re.compile(r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$")
IPV4_RE = re.compile(r"^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$")
IBAN_RE = re.compile(r"^[A-Z]{2}\d{2}[A-Z0-9]{10,30}$")
CREDIT_CARD_RE = re.compile(r"^(?:\d[ \-]?){13,19}$")
SSN_DNI_RE = re.compile(r"^(?:\d{3}-\d{2}-\d{4}|\d{8}[A-Z]|[XYZ]\d{7}[A-Z])$", re.IGNORECASE)
PHONE_RE = re.compile(r"^\+?\d[\d\s\-()]{6,18}\d$")
ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:[T\s]\d{2}:\d{2}(?::\d{2})?)?")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)

# Content-driven person-name patterns (multilingual Latin, particles, "Surname, Name", "J. Smith")
_PARTICLES = r"(?:de|del|la|las|los|van|von|der|den|da|do|dos|das|y|i|di|du|le)"
_CAP_WORD = r"[A-ZÀ-ÖØ-Þ][a-zà-öø-ÿ'’\-]+"
PERSON_NAME_SHAPE_RE = re.compile(
    rf"^(?:{_CAP_WORD}(?:\s+(?:{_PARTICLES}\s+)?{_CAP_WORD}){{1,3}}|"
    rf"{_CAP_WORD},\s+{_CAP_WORD}(?:\s+{_CAP_WORD})?|"
    rf"[A-ZÀ-ÖØ-Þ]\.\s+{_CAP_WORD}(?:\s+{_CAP_WORD})?)$"
)
PERSON_NAME_NUM_RE = re.compile(r"^[A-ZÀ-ÖØ-Þ][a-zà-öø-ÿ'’\-]+(?:\s+[A-ZÀ-ÖØ-Þ][a-zà-öø-ÿ'’\-]+){1,3}\s+\d{1,5}$")
SAFE_SHORT_CODE_RE = re.compile(
    r"^(?:[A-Z]{2}|[A-Z0-9]*\d[A-Z0-9_\-+/]{0,3}|[A-Z][A-Z0-9_\-+/]{0,3}\d|(?:[Tt]ier|[Ll]evel|[Pp]lan|[Gg]rade|[Bb]and|[Cc]lass|[Pp]hase|[Ss]tep|[Qq])\s*[0-9]+)$"
)

# Unanchored embedded PII search patterns
EMBED_EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")
EMBED_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
EMBED_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}\b")
EMBED_SSN_DNI_RE = re.compile(r"\b(?:\d{3}-\d{2}-\d{4}|\d{8}[A-Z]|[XYZ]\d{7}[A-Z])\b", re.IGNORECASE)
EMBED_PHONE_RE = re.compile(r"(?<!\w)\+?\d[\d\s\-()]{7,17}\d(?!\w)")
EMBED_CARD_RE = re.compile(r"(?<!\d)(?:\d{4}[ \-]?){3}\d{1,4}(?!\d)")

PII_TYPES = {
    "email", "phone", "iban", "credit_card", "ssn_dni", "ipv4",
    "full_name", "suspected_person_name", "address", "free_text_pii",
}
SENSITIVE_TEXT_TYPES = {"free_text", "high_cardinality_text", "ambiguous_string"}

# Explicit safe non-person vocabularies (prevents false positives on common enums/places/statuses)
NON_PERSON_PHRASES = {
    "in progress", "closed won", "closed lost", "on hold", "not started", "pending review",
    "high priority", "medium priority", "low priority", "credit card", "debit card",
    "direct debit", "bank transfer", "wire transfer", "apple pay", "google pay",
    "new york", "san francisco", "los angeles", "san diego", "las vegas", "north america",
    "south america", "latin america", "western europe", "eastern europe", "middle east",
    "united states", "united kingdom", "new zealand", "costa rica", "puerto rico",
    "saudi arabia", "south africa", "hong kong", "sao paulo", "buenos aires", "rio de janeiro",
    "monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday",
    "january", "february", "march", "april", "may", "june", "july", "august",
    "september", "october", "november", "december", "free tier", "starter plan",
    "growth plan", "enterprise plan", "self serve", "mobile app", "web app", "social media",
    "paid search", "organic search", "email marketing", "cold call", "direct mail",
    "full time", "part time", "on site", "hybrid work", "open source", "internal error",
    "bad request", "not found", "rate limited", "no data", "follow up", "active user",
    "past due", "trial expired", "general medicine", "internal medicine", "urgent care",
    "emergency room", "out patient", "in patient", "primary care", "blood test",
    "lab work", "physical therapy", "dental care", "eye exam", "mental health",
}

NON_PERSON_TOKEN_WORDS = {
    "progress", "pending", "closed", "priority", "card", "debit", "transfer", "wire",
    "cash", "invoice", "payment", "refund", "plan", "tier", "basic", "starter", "growth",
    "enterprise", "pro", "premium", "standard", "trial", "active", "inactive", "expired",
    "cancelled", "canceled", "approved", "rejected", "draft", "sent", "paid", "unpaid",
    "overdue", "partial", "online", "offline", "retail", "wholesale", "direct", "organic",
    "referral", "partner", "channel", "web", "mobile", "desktop", "android", "ios",
    "windows", "linux", "macos", "chrome", "safari", "firefox", "america", "europe",
    "asia", "africa", "oceania", "north", "south", "east", "west", "central",
    "search", "media", "marketing", "inbound", "outbound", "error", "warning", "info",
    "success", "failed", "unknown", "other", "none", "service", "product", "system",
    "account", "loan", "mortgage", "savings", "checking", "credit", "deposit", "withdrawal",
    "medicine", "clinic", "hospital", "care", "therapy", "exam", "lab", "surgery",
    "cardiology", "neurology", "pediatrics", "oncology", "orthopedics", "radiology",
    "dept", "department", "team", "unit", "branch", "store", "warehouse", "office",
    "states", "kingdom", "republic", "island", "islands", "city", "county", "state",
}

# Multilingual header hints (EN, ES, FR, DE, PT, IT)
NAME_HINTS = {
    "full_name", "fullname", "first_name", "last_name", "surname", "name",
    "nombre", "nombre_completo", "apellido", "apellidos", "titular", "contacto",
    "nom", "prenom", "vorname", "nachname", "nome", "cognome", "sobrenome",
    "patient_name", "employee_name", "customer_name", "client_name", "owner_name",
}
NAME_SUFFIXES = (
    "_name", "fullname", "_nombre", "_apellido", "_prenom", "_vorname", "_nachname", "_nome", "_cognome",
)
NON_PERSON_NAME_WORDS = (
    "company", "clinic", "product", "project", "service", "table", "file", "brand",
    "org", "dept", "team", "city", "country", "plan", "tier", "stage", "status",
)
EMAIL_HINTS = ("email", "e_mail", "mail", "correo", "courriel")
PHONE_HINTS = ("phone", "mobile", "tel", "cell", "telefono", "movil", "celular", "telefon", "handy")
ADDRESS_HINTS = (
    "address", "street", "postal", "zip_code", "direccion", "domicilio", "calle",
    "adresse", "strasse", "indirizzo", "endereco", "morada",
)
SSN_HINTS = (
    "ssn", "dni", "nie", "nif", "cif", "curp", "rfc", "cpf", "cnpj",
    "nin", "nir", "national_id", "tax_id", "passport", "pasaporte",
)
IBAN_HINTS = ("iban", "bank_account", "routing", "cuenta_bancaria")
CC_HINTS = ("card_number", "credit_card", "cc_num", "tarjeta", "pan")
FREE_TEXT_HINTS = (
    "observaciones", "observacion", "notas", "nota", "notes", "note",
    "comments", "comment", "comentarios", "comentario", "commentaires",
    "bemerkungen", "notizen", "description", "descripcion", "remarks",
    "memo", "message", "mensaje", "bio", "summary", "resumen",
    "details", "detalles", "body", "text", "texto", "feedback",
    "reason", "motivo", "observacoes", "osservazioni",
)
QUASI_ID_HINTS = (
    "dob", "birth_date", "birthdate", "fecha_nacimiento", "nacimiento",
    "postal_code", "zip", "zip_code", "codigo_postal", "cp",
    "ip_address", "device_id", "user_agent", "age", "edad", "gender", "sexo", "alter",
)

# Explicit safe categorical header allowlist (known non-identifying dimensions/enums)
SAFE_CATEGORICAL_HINTS = {
    "status", "state", "tier", "plan", "plan_type", "country", "country_code",
    "currency", "channel", "segment", "region", "department", "dept", "category",
    "subcategory", "priority", "severity", "type", "kind", "grade", "quarter",
    "method", "payment_method", "stage", "level", "device", "browser", "os",
    "platform", "language", "locale", "industry", "vertical", "specialty",
    "diagnosis_code", "account_type", "tx_type", "outcome", "result", "gender",
    "sex", "role_type", "risk_band", "risk_level", "subscription_tier",
    "billing_cycle", "environment", "env", "source", "medium", "unit", "currency_code",
    "visit_type", "claim_status", "tx_status", "order_status", "payment_status",
    "estado", "pais", "moneda", "canal", "segmento", "categoria", "prioridad",
    "tipo", "metodo", "metodo_pago", "nivel", "idioma", "especialidad",
    "card_brand", "insurance", "insurance_type", "product_category", "product_line",
    "merchant_category", "shipping_method", "device_type", "signup_channel",
    "cohort", "bucket", "group_band", "age_group", "age_band",
}

BOOL_TOKENS = {"true", "false", "yes", "no", "si", "sí", "1", "0"}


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


def _is_header_match(low_name: str, exact_or_substr: tuple[str, ...]) -> bool:
    tokens = [t for t in re.split(r"[^a-z0-9]+", low_name) if t]
    for h in exact_or_substr:
        if h in low_name and (len(h) >= 4 or h in tokens):
            return True
    return False


def is_safe_categorical_header(name: str) -> bool:
    low = name.lower().strip()
    if low in SAFE_CATEGORICAL_HINTS:
        return True
    tokens = [t for t in re.split(r"[^a-z0-9]+", low) if t]
    return bool(tokens) and (tokens[-1] in SAFE_CATEGORICAL_HINTS and not any(w in low for w in ("owner", "manager", "agent", "rep", "user", "person", "staff", "emp", "cust", "client", "patient", "doctor", "name", "nombre")))


def is_safe_short_code(unique_values: list[str]) -> bool:
    if not unique_values:
        return False
    hits = sum(1 for v in unique_values if SAFE_SHORT_CODE_RE.match(v.strip()))
    return (hits / len(unique_values)) >= 0.9


def looks_like_person_name_or_entity(unique_values: list[str]) -> tuple[bool, float]:
    """Header-agnostic, cardinality-agnostic check for person-name values.

    Triggers even when a column has only 1–3 repeated names across 100+ rows!
    """
    cleaned = [v.strip() for v in unique_values if v and v.strip()]
    if not cleaned:
        return False, 0.0

    hits = 0
    for val in cleaned:
        low = val.lower()
        if low in NON_PERSON_PHRASES:
            continue
        if any(ch.isdigit() for ch in val):
            if PERSON_NAME_NUM_RE.match(val):
                words = {w.lower() for w in re.split(r"[^A-Za-zÀ-ÖØ-Þà-öø-ÿ]+", val) if w}
                if not (words & NON_PERSON_TOKEN_WORDS):
                    hits += 1
            continue
        if any(sym in val for sym in ("@", "/", "\\", "_", ":", ";", "=", "$", "%", "#")):
            continue
        words = [w.lower() for w in re.split(r"[^A-Za-zÀ-ÖØ-Þà-öø-ÿ]+", val) if w]
        if len(words) < 2 or len(words) > 5:
            continue
        if set(words) & NON_PERSON_TOKEN_WORDS:
            continue
        if PERSON_NAME_SHAPE_RE.match(val):
            hits += 1

    ratio = hits / len(cleaned)
    return ratio >= 0.6, round(ratio, 3)


def extract_embedded_pii_tokens(text: str) -> list[str]:
    """Return unanchored PII-like tokens embedded anywhere inside free text."""
    if not text:
        return []
    s = str(text)
    s_no_dates = re.sub(r"\b\d{4}-\d{2}-\d{2}(?:[T\s]\d{2}:\d{2}(?::\d{2})?)?\b", " ", s)
    hits: list[str] = []
    for pat in (EMBED_EMAIL_RE, EMBED_IPV4_RE, EMBED_IBAN_RE, EMBED_SSN_DNI_RE, EMBED_CARD_RE):
        for m in pat.finditer(s_no_dates):
            tok = m.group(0).strip().lower()
            if tok:
                hits.append(tok)
    for m in EMBED_PHONE_RE.finditer(s_no_dates):
        tok = m.group(0).strip()
        digits = sum(ch.isdigit() for ch in tok)
        if digits >= 9 and ("+" in tok or "-" in tok or "(" in tok or " " in tok):
            hits.append(tok.lower())
    return hits


def classify_column(
    name: str,
    raw_values: list[Any],
    *,
    privacy_mode: str = "strict",
    allow_verbatim: bool = False,
) -> dict[str, Any]:
    non_null = [str(v).strip() for v in raw_values if v is not None and str(v).strip() != ""]
    total = max(len(raw_values), 1)
    null_rate = 1.0 - (len(non_null) / total)
    sample = non_null[:300]
    unique_vals = sorted(set(non_null))
    low_name = name.lower().strip()
    distinct_count = len(unique_vals)
    distinct_ratio = distinct_count / max(len(non_null), 1)
    is_unique = len(non_null) > 0 and distinct_count == len(non_null)
    avg_len = sum(len(s) for s in sample) / max(len(sample), 1)
    avg_words = sum(len(s.split()) for s in sample) / max(len(sample), 1)

    is_quasi_id = any(
        (h == low_name or (len(h) >= 4 and h in low_name) or h in re.split(r"[^a-z0-9]+", low_name))
        for h in QUASI_ID_HINTS
    )

    detected_type = "categorical"
    confidence = 0.75
    strategy = "empirical_category"
    is_int = False
    contains_embedded_pii = False
    needs_review = False
    review_reason = ""
    safe_enum = False

    if not sample:
        return {
            "name": name,
            "detected_type": "categorical",
            "is_pii": False,
            "is_sensitive_text": False,
            "contains_embedded_pii": False,
            "quasi_identifier": is_quasi_id,
            "needs_review": False,
            "review_reason": "",
            "safe_enum": True,
            "confidence": 0.5,
            "null_rate": 1.0,
            "distinct_count": 0,
            "distinct_ratio": 0.0,
            "avg_len": 0.0,
            "is_unique": False,
            "is_int": False,
            "strategy": "empirical_category",
        }

    # 1) High-precision anchored types & multilingual header hints
    email_r = _match_ratio(sample, EMAIL_RE)
    if email_r >= 0.7 or (_is_header_match(low_name, EMAIL_HINTS) and email_r >= 0.3):
        detected_type, confidence, strategy = "email", max(0.95, email_r), "synthetic_pii"

    if detected_type == "categorical" and _match_ratio(sample, IPV4_RE) >= 0.7:
        detected_type, confidence, strategy = "ipv4", _match_ratio(sample, IPV4_RE), "synthetic_pii"

    if detected_type == "categorical":
        iban_norm = [s.replace(" ", "") for s in sample]
        iban_r = _match_ratio(iban_norm, IBAN_RE)
        if iban_r >= 0.7 or (_is_header_match(low_name, IBAN_HINTS) and iban_r >= 0.3):
            detected_type, confidence, strategy = "iban", 0.96, "synthetic_pii"

    if detected_type == "categorical" and _match_ratio(sample, CREDIT_CARD_RE) >= 0.7 and _is_header_match(low_name, CC_HINTS):
        detected_type, confidence, strategy = "credit_card", 0.95, "synthetic_pii"

    if detected_type == "categorical":
        ssn_r = _match_ratio(sample, SSN_DNI_RE)
        if ssn_r >= 0.65 or (_is_header_match(low_name, SSN_HINTS) and ssn_r >= 0.3):
            detected_type, confidence, strategy = "ssn_dni", 0.95, "synthetic_pii"

    if detected_type == "categorical" and _match_ratio(sample, UUID_RE) >= 0.8:
        detected_type, confidence, strategy = "uuid_id", 0.99, "synthetic_id"

    if detected_type == "categorical" and _match_ratio(sample, ISO_DATE_RE) >= 0.75:
        detected_type, confidence, strategy = "date", _match_ratio(sample, ISO_DATE_RE), "empirical_date"

    if detected_type == "categorical" and (
        _match_ratio(sample, PHONE_RE) >= 0.7
        and "date" not in low_name
        and "dob" not in low_name
        and "fecha" not in low_name
        and (_is_header_match(low_name, PHONE_HINTS) or any("+" in s or s.count("-") >= 2 for s in sample[:10]))
    ):
        detected_type, confidence, strategy = "phone", _match_ratio(sample, PHONE_RE), "synthetic_pii"

    # Numeric check (not IDs)
    if detected_type == "categorical" and not low_name.endswith("_id") and low_name != "id":
        num_hits = sum(1 for s in sample if _is_number(s))
        if num_hits / len(sample) >= 0.9:
            detected_type = "numeric"
            confidence = num_hits / len(sample)
            strategy = "gaussian_copula"
            is_int = all(float(s).is_integer() and "." not in s for s in sample)

    # Boolean check
    if (
        detected_type == "categorical"
        and all(s.lower() in BOOL_TOKENS for s in sample)
        and len(set(s.lower() for s in sample)) <= 2
        and any(s.lower() in {"true", "false", "yes", "no", "si", "sí"} for s in sample)
    ):
        detected_type, confidence, strategy = "boolean", 0.98, "empirical_category"
        safe_enum = True

    # Generic ID detection
    if detected_type == "categorical" and (low_name.endswith("_id") or low_name == "id") and distinct_ratio >= 0.3:
        detected_type, confidence, strategy = "uuid_id", 0.95, "synthetic_id"

    # 2) Explicit multilingual person name & address hints
    if detected_type == "categorical" and (
        low_name in NAME_HINTS
        or (
            any(low_name.endswith(sfx) for sfx in NAME_SUFFIXES)
            and not any(w in low_name for w in NON_PERSON_NAME_WORDS)
            and distinct_ratio > 0.25
        )
    ):
        if not any(w in low_name for w in NON_PERSON_NAME_WORDS):
            detected_type, confidence, strategy = "full_name", 0.90, "synthetic_pii"

    if detected_type == "categorical" and _is_header_match(low_name, ADDRESS_HINTS):
        detected_type, confidence, strategy = "address", 0.88, "synthetic_pii"

    # 3) Unanchored embedded-PII scan across EVERY remaining string column
    if detected_type == "categorical":
        if any(extract_embedded_pii_tokens(s) for s in non_null):
            contains_embedded_pii = True
            detected_type = "free_text_pii"
            confidence = 0.94
            strategy = "redact_free_text"

    # 4) Structural free-text & unknown high-cardinality guard
    if detected_type == "categorical":
        if _is_header_match(low_name, FREE_TEXT_HINTS) or avg_len >= 28.0 or avg_words >= 3.5:
            detected_type = "free_text"
            confidence = 0.86
            strategy = "redact_free_text"
        elif distinct_count > 12 and distinct_ratio >= 0.35:
            is_person, p_ratio = looks_like_person_name_or_entity(unique_vals)
            if is_person:
                detected_type = "full_name"
                confidence = round(0.75 + 0.2 * p_ratio, 3)
                strategy = "synthetic_pii"
            else:
                detected_type = "high_cardinality_text"
                confidence = 0.82
                strategy = "synthetic_token"

    # 5) CONTENT-DRIVEN low/medium-cardinality person-name detector (HEADER-AGNOSTIC & UNCONDITIONAL!)
    # Runs even if header matches SAFE_CATEGORICAL_HINTS — only explicit allow_verbatim_columns overrides!
    if detected_type == "categorical" and not allow_verbatim:
        is_safe_hdr = is_safe_categorical_header(name)
        is_short = is_safe_short_code(unique_vals)
        is_person, p_ratio = looks_like_person_name_or_entity(unique_vals)
        if is_person:
            detected_type = "suspected_person_name"
            confidence = round(0.78 + 0.18 * p_ratio, 3)
            strategy = "pseudonym_category"
            needs_review = True
            review_reason = (
                f"{int(round(p_ratio * 100))}% of distinct values match person-name patterns "
                f"(even with {distinct_count} unique value(s)); pseudonymized 1:1 to preserve frequencies with 0% reuse."
            )
        elif is_safe_hdr or is_short:
            safe_enum = True
            strategy = "empirical_category"
        else:
            # Conservative default for opaque/unreviewed string columns in strict mode
            detected_type = "ambiguous_string"
            confidence = 0.65
            needs_review = True
            if privacy_mode == "strict":
                strategy = "pseudonym_category"
                review_reason = (
                    "Unreviewed low/medium-cardinality text column — pseudonymized 1:1 by default in strict mode "
                    "(preserves distribution; pass allow_verbatim_columns to opt in)."
                )
            else:
                strategy = "empirical_category"
                review_reason = (
                    "Unreviewed text column copied verbatim in balanced mode — verify no names or identifiers exist."
                )
    elif detected_type == "categorical" and allow_verbatim:
        safe_enum = True
        strategy = "empirical_category"

    return {
        "name": name,
        "detected_type": detected_type,
        "is_pii": detected_type in PII_TYPES,
        "is_sensitive_text": detected_type in SENSITIVE_TEXT_TYPES,
        "contains_embedded_pii": contains_embedded_pii,
        "quasi_identifier": is_quasi_id,
        "needs_review": needs_review,
        "review_reason": review_reason,
        "safe_enum": safe_enum,
        "confidence": round(confidence, 3),
        "null_rate": round(null_rate, 4),
        "distinct_count": distinct_count,
        "distinct_ratio": round(distinct_ratio, 3),
        "avg_len": round(avg_len, 1),
        "is_unique": is_unique,
        "is_int": is_int,
        "strategy": strategy,
    }


def detect_schema_and_relationships(
    tables: dict[str, list[dict[str, Any]]],
    *,
    privacy_mode: str = "strict",
    allow_verbatim_columns: set[str] | None = None,
) -> dict[str, Any]:
    """Classify every column conservatively and automatically discover multi-table PK/FK links."""
    allow_set = {c.lower().strip() for c in (allow_verbatim_columns or set())}
    schemas: dict[str, dict[str, Any]] = {}
    pk_candidates: dict[str, tuple[str, set[str]]] = {}

    for tname, rows in tables.items():
        cols = list(rows[0].keys()) if rows else []
        col_profiles = []
        for c in cols:
            full_key = f"{tname}.{c}".lower()
            allow = (c.lower().strip() in allow_set) or (full_key in allow_set)
            col_profiles.append(
                classify_column(c, [r.get(c) for r in rows], privacy_mode=privacy_mode, allow_verbatim=allow)
            )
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
                cp["needs_review"] = False
                cp["review_reason"] = ""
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

    return {
        "tables": schemas,
        "relationships": relationships,
        "privacy_mode": privacy_mode,
        "allow_verbatim_columns": sorted(allow_set),
    }
