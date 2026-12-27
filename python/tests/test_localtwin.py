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
    assert "PASS — ZERO LEAKAGE VERIFIED" in html

    loaded = load_tables_from_path(out_dir)
    assert len(loaded["customers"]) == 150
    assert len(loaded["invoices"]) == 450

    # Ensure HTML certificate renders safely even standalone
    cert2 = render_audit_certificate_html(audit_tables(real, loaded))
    assert "LocalTwin Privacy" in cert2
