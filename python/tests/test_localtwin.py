"""End-to-end test suite for LocalTwin (zero-dependency pure Python)."""

from __future__ import annotations

import math
import random
import sqlite3
import sys
from pathlib import Path

PY_DIR = Path(__file__).resolve().parents[1]
if str(PY_DIR) not in sys.path:
    sys.path.insert(0, str(PY_DIR))

from localtwin import (  # noqa: E402
    audit_tables,
    detect_schema_and_relationships,
    render_audit_certificate_html,
    synthesize_tables,
)
from localtwin.cli import main as cli_main  # noqa: E402
from localtwin.copula import _pearson  # noqa: E402
from localtwin.exporter import load_tables_from_path, save_tables  # noqa: E402


def _make_demo_relational() -> dict[str, list[dict]]:
    rng = random.Random(101)
    customers = []
    for i in range(1, 151):
        spend = round(rng.uniform(1000.0, 25000.0), 2)
        churn = round(max(0.02, min(0.98, 0.9 - spend / 30000.0 + rng.gauss(0, 0.08))), 3)
        customers.append(
            {
                "customer_id": f"CUST-{i:04d}",
                "full_name": f"RealPerson{i} RealLast{i}",
                "email": f"realuser{i}@realcompany.com",
                "phone": f"+34-600-{i:03d}-{1000 + i}",
                "iban": f"ES912100041845020005{i:04d}",
                "plan": rng.choice(["Starter", "Growth", "Enterprise"]),
                "annual_spend_eur": spend,
                "churn_risk_score": churn,
            }
        )
    invoices = []
    for j in range(1, 451):
        amt = round(rng.uniform(100.0, 4000.0), 2)
        tax = round(amt * 0.21, 2)
        invoices.append(
            {
                "invoice_id": f"INV-{j:05d}",
                "customer_id": f"CUST-{rng.randint(1, 150):04d}",
                "amount_eur": amt,
                "tax_eur": tax,
                "paid": rng.choice(["true", "false"]),
            }
        )
    return {"customers": customers, "invoices": invoices}


def test_pii_detection_and_fk_discovery():
    tables = _make_demo_relational()
    info = detect_schema_and_relationships(tables)
    c_cols = {c["name"]: c for c in info["tables"]["customers"]["columns"]}
    assert c_cols["email"]["detected_type"] == "email"
    assert c_cols["email"]["is_pii"] is True
    assert c_cols["iban"]["detected_type"] == "iban"
    assert c_cols["iban"]["is_pii"] is True
    assert c_cols["phone"]["detected_type"] == "phone"
    assert c_cols["annual_spend_eur"]["detected_type"] == "numeric"
    assert info["tables"]["customers"]["primary_key"] == "customer_id"
    assert any(
        r["child_table"] == "invoices" and r["parent_table"] == "customers" and r["child_column"] == "customer_id"
        for r in info["relationships"]
    )


def test_copula_correlation_zero_leakage_and_fk_integrity():
    real = _make_demo_relational()
    synth, info = synthesize_tables(real, scale=1.5, seed=42)
    audit = audit_tables(real, synth, schema_info=info)
    s = audit["summary"]

    assert s["exact_row_leakage_pct"] == 0.0
    assert s["pii_token_leakage_pct"] == 0.0
    assert s["fk_integrity_pct"] == 100.0
    assert s["statistical_fidelity_pct"] >= 85.0
    assert s["correlation_preservation_pct"] >= 85.0
    assert s["pass_privacy"] is True
    assert s["pass_integrity"] is True

    # Confirm strong negative correlation spend <-> churn preserved
    r_spend = [r["annual_spend_eur"] for r in real["customers"]]
    r_churn = [r["churn_risk_score"] for r in real["customers"]]
    s_spend = [r["annual_spend_eur"] for r in synth["customers"]]
    s_churn = [r["churn_risk_score"] for r in synth["customers"]]
    r_corr = _pearson(r_spend, r_churn)
    s_corr = _pearson(s_spend, s_churn)
    assert abs(r_corr - s_corr) < 0.12, f"Correlation drift too high: real={r_corr:.3f}, synth={s_corr:.3f}"


def test_sqlite_roundtrip_and_cli(tmp_path):
    real = _make_demo_relational()
    src_dir = tmp_path / "real"
    out_dir = tmp_path / "synth"
    cert = tmp_path / "audit.html"
    save_tables(real, src_dir, fmt="sqlite")
    db_file = src_dir / "synthetic_twin.db"
    assert db_file.exists()

    rc = cli_main(["synth", str(db_file), "--out", str(out_dir), "--scale", "1.0", "--seed", "7", "--audit", str(cert)])
    assert rc == 0
    assert (out_dir / "customers.csv").exists()
    assert (out_dir / "invoices.csv").exists()
    html = cert.read_text(encoding="utf-8")
    assert "HEURISTIC AUDIT PASSED — 0 OBSERVED REUSE (NOT FORMAL DP)" in html

    loaded = load_tables_from_path(out_dir)
    assert len(loaded["customers"]) == 150
    assert len(loaded["invoices"]) == 450

    # Ensure HTML certificate renders safely even standalone
    cert2 = render_audit_certificate_html(audit_tables(real, loaded))
    assert "LocalTwin Privacy" in cert2


def test_codex_regression_spanish_pii_embedded_notes_and_ks():
    """Regression test reproducing Codex audit findings (id, nombre, email, observaciones w/ emails)."""
    from localtwin.auditor import _ks_statistic
    from localtwin.pii import extract_embedded_pii_tokens

    # 1) Exact KS statistic with tied values
    assert _ks_statistic([1, 1, 1], [1, 1, 1]) == 0.0
    assert _ks_statistic([5, 5, 10, 10], [5, 5, 10, 10]) == 0.0
    assert _ks_statistic([1, 1, 1], [2, 2, 2]) == 1.0

    # 2) Codex exact 100-row Spanish fixture with emails embedded in free-text observaciones
    rows = [
        {
            "id": i,
            "nombre": f"Carlos Perez {i}",
            "email": f"carlos{i}@empresa.es",
            "observaciones": f"Contactar a carlos{i}@empresa.es urgente #{i}",
        }
        for i in range(1, 101)
    ]
    real = {"clientes": rows}
    synth, info = synthesize_tables(real, scale=1.0, seed=42)
    audit = audit_tables(real, synth, schema_info=info)
    s = audit["summary"]

    real_names = {r["nombre"] for r in rows}
    real_obs = {r["observaciones"] for r in rows}
    real_emails = {r["email"].lower() for r in rows}

    assert sum(1 for r in synth["clientes"] if r["nombre"] in real_names) == 0
    assert sum(1 for r in synth["clientes"] if r["observaciones"] in real_obs) == 0
    for r in synth["clientes"]:
        found = extract_embedded_pii_tokens(str(r["observaciones"]))
        assert not (set(found) & real_emails), f"Embedded email leaked: {r['observaciones']}"

    assert s["exact_row_leakage_pct"] == 0.0
    assert s["pii_token_leakage_pct"] == 0.0
    assert s["verbatim_text_reuse_pct"] == 0.0
    assert s["pass_privacy"] is True
    assert s["formal_dp"] is False

    # 3) Independent auditor MUST catch a deliberately leaky dataset!
    leaky_synth = {
        "clientes": [
            {
                "id": f"SYN-{i}",
                "nombre": rows[i]["nombre"],
                "email": f"fake{i}@example.invalid",
                "observaciones": rows[i]["observaciones"],
            }
            for i in range(100)
        ]
    }
    leaky_audit = audit_tables(real, leaky_synth)
    ls = leaky_audit["summary"]
    assert ls["pii_token_leakage_pct"] > 0.0
    assert ls["verbatim_text_reuse_pct"] > 0.0
    assert ls["pass_privacy"] is False


def test_multilingual_unknown_columns_and_quasi_ids():
    """Verify FR/DE headers, unknown high-cardinality text, and quasi-identifier flagging."""
    rows = [
        {
            "id": i,
            "prenom": f"Jean Luc {i}",
            "courriel": f"jean{i}@maison.fr",
            "bemerkungen": f"Privat notiz fuer kunde {i} am montag",
            "campo_x": f"OpaqueSecretToken_{i}_XYZ",
            "fecha_nacimiento": f"198{i % 10}-0{(i % 9) + 1}-15",
            "codigo_postal": f"280{i:02d}",
        }
        for i in range(1, 51)
    ]
    real = {"eu_records": rows}
    synth, info = synthesize_tables(real, scale=1.0, seed=99)
    cols = {c["name"]: c for c in info["tables"]["eu_records"]["columns"]}

    assert cols["prenom"]["is_pii"] is True
    assert cols["courriel"]["detected_type"] == "email"
    assert cols["bemerkungen"]["strategy"] == "redact_free_text"
    assert cols["campo_x"]["strategy"] in {"synthetic_token", "redact_free_text"}
    assert cols["fecha_nacimiento"]["quasi_identifier"] is True
    assert cols["codigo_postal"]["quasi_identifier"] is True

    audit = audit_tables(real, synth, schema_info=info)
    assert audit["summary"]["verbatim_text_reuse_pct"] == 0.0
    assert audit["summary"]["pass_privacy"] is True
    assert "eu_records.fecha_nacimiento" in audit["summary"]["quasi_identifier_columns"]
    assert "eu_records.codigo_postal" in audit["summary"]["quasi_identifier_columns"]
