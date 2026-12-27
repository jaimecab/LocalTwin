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


def test_codex_low_cardinality_repeated_names_and_ambiguous_columns():
    """Exact Codex reproduction: 100 rows, seed 42, 3 repeated names in responsable/comercial/asesor + opaque cols."""
    names_pool = ["Ana García", "Carlos Mendoza", "Lucía Fernández"]
    opaque_pool = ["AlphaZone", "BetaUnit", "GammaCore"]
    rows = [
        {
            "id": i,
            "responsable": names_pool[i % 3],
            "comercial": names_pool[(i + 1) % 3],
            "asesor": names_pool[(i + 2) % 3],
            "col_a": opaque_pool[i % 3],
            "x_field": ["Nivel Uno", "Nivel Dos", "Nivel Tres"][i % 3],
            "tag_1": ["Bluebird", "Redwing", "Starling"][i % 3],
            "status": ["Active", "Pending", "Closed"][i % 3],
        }
        for i in range(100)
    ]
    real = {"deals": rows}
    synth, info = synthesize_tables(real, scale=1.0, seed=42)
    cols = {c["name"]: c for c in info["tables"]["deals"]["columns"]}

    # Header-agnostic person-name detection MUST catch all 3 repeated-name columns!
    for cn in ("responsable", "comercial", "asesor"):
        assert cols[cn]["detected_type"] == "suspected_person_name", f"{cn} misclassified as {cols[cn]['detected_type']}"
        assert cols[cn]["is_pii"] is True
        assert cols[cn]["needs_review"] is True
        assert cols[cn]["strategy"] == "pseudonym_category"
        real_set = {r[cn].lower() for r in rows}
        leaks = sum(1 for r in synth["deals"] if str(r[cn]).lower() in real_set)
        assert leaks == 0, f"{cn} reused {leaks} real names!"

    # Opaque unreviewed string columns MUST be pseudonymized in strict mode!
    for cn in ("col_a", "x_field", "tag_1"):
        assert cols[cn]["strategy"] == "pseudonym_category", f"{cn} strategy was {cols[cn]['strategy']}"
        real_set = {r[cn].lower() for r in rows}
        leaks = sum(1 for r in synth["deals"] if str(r[cn]).lower() in real_set)
        assert leaks == 0, f"{cn} reused {leaks} original strings!"

    # Safe enum header `status` remains verbatim empirical_category
    assert cols["status"]["strategy"] == "empirical_category"

    audit = audit_tables(real, synth, schema_info=info)
    s = audit["summary"]
    assert s["pii_token_leakage_pct"] == 0.0
    assert s["suspected_entity_reuse_pct"] == 0.0
    assert s["unreviewed_verbatim_columns"] == []
    assert s["pass_privacy"] is True
    assert s["statistical_fidelity_pct"] >= 85.0
    assert len(s["ambiguous_columns_protected"]) >= 6

    # Negative auditor test: manually copied names MUST fail privacy audit!
    tampered = {
        "deals": [
            {
                **synth["deals"][i],
                "responsable": rows[i]["responsable"],
                "comercial": rows[i]["comercial"],
                "asesor": rows[i]["asesor"],
            }
            for i in range(100)
        ]
    }
    bad_audit = audit_tables(real, tampered)
    bs = bad_audit["summary"]
    assert bs["suspected_entity_reuse_pct"] >= 75.0
    assert bad_audit["tables"]["deals"]["suspected_entity_reuses"] == 300
    assert bs["pii_token_leakage_pct"] > 0.0
    for leaked_col in ("deals.responsable", "deals.comercial", "deals.asesor"):
        assert leaked_col in bs["unreviewed_verbatim_columns"]
    assert bs["pass_privacy"] is False

    # Allowlist test: explicit approval allows verbatim copy cleanly
    allow = {"custom_tier"}
    rows_allow = [
        {"id": i, "custom_tier": ["Gold", "Silver", "Bronze"][i % 3], "status": "Active"}
        for i in range(30)
    ]
    real_a = {"accounts": rows_allow}
    synth_a, info_a = synthesize_tables(real_a, scale=1.0, seed=7, allow_verbatim_columns=allow)
    audit_a = audit_tables(real_a, synth_a, schema_info=info_a, allow_verbatim_columns=allow)
    assert audit_a["summary"]["pass_privacy"] is True
    assert audit_a["summary"]["unreviewed_verbatim_columns"] == []
    assert {r["custom_tier"] for r in synth_a["accounts"]} <= {"Gold", "Silver", "Bronze"}


def test_european_bom_semicolon_rfc4180_csv(tmp_path):
    """Verify UTF-8 BOM + semicolon delimiter + quoted commas/newlines load cleanly."""
    p = tmp_path / "eu_export.csv"
    content = '\ufeffid;status;amount;notes\n1;Active;125.50;"Line 1, with comma\nLine 2"\n2;Pending;240.00;"OK; fine"\n'
    p.write_text(content, encoding="utf-8")
    loaded = load_tables_from_path(p)
    assert len(loaded["eu_export"]) == 2
    assert loaded["eu_export"][0]["id"] == "1"
    assert "Line 2" in loaded["eu_export"][0]["notes"]
    assert loaded["eu_export"][1]["notes"] == "OK; fine"


def test_auditor_blocks_header_rename_short_names_and_zwsp_bypass():
    """Verify critical-auditor findings: short Title-Case names, renamed 'status' header, ZWSP & cyclic FK."""
    # 1) Short 3-4 letter human names ("Ana", "Juan", "John", "Mary") must NOT pass as safe short codes!
    rows_short = [{"id": i, "tag": ["Ana", "Juan", "John", "Mary"][i % 4]} for i in range(40)]
    s_short, info_short = synthesize_tables({"t": rows_short}, scale=1.0, seed=11)
    assert {c["name"]: c for c in info_short["tables"]["t"]["columns"]}["tag"]["strategy"] == "pseudonym_category"
    assert audit_tables({"t": rows_short}, s_short, schema_info=info_short)["summary"]["pass_privacy"] is True

    # 2) Real person names disguised under a SAFE_CATEGORICAL_HINTS header ('status') MUST still be caught!
    rows_ren = [{"id": i, "status": ["Maria Garcia", "John Smith", "Carlos Perez"][i % 3]} for i in range(45)]
    s_ren, info_ren = synthesize_tables({"t": rows_ren}, scale=1.0, seed=12)
    assert {c["name"]: c for c in info_ren["tables"]["t"]["columns"]}["status"]["detected_type"] == "suspected_person_name"
    assert audit_tables({"t": rows_ren}, s_ren, schema_info=info_ren)["summary"]["pass_privacy"] is True

    # 3) Zero-width space & double-space bypass MUST be caught by independent auditor!
    tampered_zw = {"t": [{"id": f"SYN-{i}", "status": "Maria\u200b  Garcia"} for i in range(45)]}
    bad_zw = audit_tables({"t": rows_ren}, tampered_zw)
    assert bad_zw["summary"]["pass_privacy"] is False
    assert bad_zw["summary"]["suspected_entity_reuse_pct"] == 100.0

    # 4) Cyclic FKs must maintain 100.0% FK integrity via second-pass remap!
    cyc = {"a": [{"a_id": "A1", "b_id": "B1", "val": 10}], "b": [{"b_id": "B1", "a_id": "A1", "val": 20}]}
    s_cyc, i_cyc = synthesize_tables(cyc, scale=1.0, seed=3)
    a_cyc = audit_tables(cyc, s_cyc, schema_info=i_cyc)
    assert a_cyc["summary"]["fk_integrity_pct"] == 100.0
