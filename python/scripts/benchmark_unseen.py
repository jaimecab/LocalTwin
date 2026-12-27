"""Unseen hold-out benchmark for LocalTwin across 3 multi-table schemas (12,000 rows)."""

from __future__ import annotations

import math
import random
import sys
import time
from pathlib import Path

PY_DIR = Path(__file__).resolve().parents[1]
if str(PY_DIR) not in sys.path:
    sys.path.insert(0, str(PY_DIR))

from localtwin import audit_tables, synthesize_tables  # noqa: E402


def gen_ecommerce(seed: int = 1) -> dict[str, list[dict]]:
    rng = random.Random(seed)
    users = []
    for i in range(1, 1001):
        age = rng.randint(18, 72)
        ltv = round(max(20.0, age * 28.0 + rng.gauss(0, 220.0)), 2)
        users.append({
            "user_id": f"U-{i:05d}",
            "full_name": f"Shopper{i} Test{i}",
            "email": f"buyer{i}@store-real.org",
            "country": rng.choice(["US", "DE", "UK", "ES", "FR"]),
            "age": age,
            "ltv_usd": ltv,
        })
    orders = []
    for j in range(1, 4001):
        qty = rng.randint(1, 8)
        price = round(qty * rng.uniform(18.0, 55.0), 2)
        orders.append({
            "order_id": f"O-{j:06d}",
            "user_id": f"U-{rng.randint(1, 1000):05d}",
            "qty": qty,
            "order_total": price,
            "channel": rng.choice(["Web", "iOS", "Android"]),
        })
    return {"users": users, "orders": orders}


def gen_banking(seed: int = 2) -> dict[str, list[dict]]:
    rng = random.Random(seed)
    accounts = []
    for i in range(1, 1001):
        income = round(rng.lognormvariate(10.6, 0.45), 2)
        limit = round(income * 0.35 + rng.gauss(0, 2000), 2)
        accounts.append({
            "account_id": f"AC-{i:05d}",
            "iban": f"DE8937040044053201{i:04d}",
            "email": f"acct{i}@bank-real.net",
            "annual_income": income,
            "credit_limit": max(500.0, limit),
            "tier": rng.choice(["Standard", "Gold", "Platinum"]),
        })
    txns = []
    for j in range(1, 4001):
        amt = round(abs(rng.gauss(120.0, 90.0)) + 5.0, 2)
        fee = round(amt * 0.015, 2)
        txns.append({
            "txn_id": f"TX-{j:06d}",
            "account_id": f"AC-{rng.randint(1, 1000):05d}",
            "amount_eur": amt,
            "fee_eur": fee,
            "merchant_cat": rng.choice(["Grocery", "Travel", "Tech", "Dining", "Health"]),
        })
    return {"accounts": accounts, "transactions": txns}


def gen_clinical(seed: int = 3) -> dict[str, list[dict]]:
    rng = random.Random(seed)
    patients = []
    for i in range(1, 601):
        bmi = round(max(16.0, min(45.0, rng.gauss(26.5, 4.8))), 1)
        bp = round(92.0 + bmi * 1.45 + rng.gauss(0, 8.0), 1)
        glucose = round(65.0 + bmi * 1.8 + rng.gauss(0, 12.0), 1)
        patients.append({
            "patient_id": f"PT-{i:04d}",
            "full_name": f"Patient{i} Real{i}",
            "ssn": f"{rng.randint(100,899)}-{rng.randint(10,99)}-{rng.randint(1000,9999)}",
            "bmi": bmi,
            "systolic_bp": bp,
            "glucose_mg_dl": glucose,
            "blood_type": rng.choice(["O+", "A+", "B+", "AB+", "O-", "A-"]),
        })
    visits = []
    for j in range(1, 1401):
        bill = round(max(60.0, rng.gauss(340.0, 120.0)), 2)
        visits.append({
            "visit_id": f"V-{j:05d}",
            "patient_id": f"PT-{rng.randint(1, 600):04d}",
            "bill_usd": bill,
            "insured": rng.choice(["true", "false"]),
        })
    return {"patients": patients, "visits": visits}


def main() -> None:
    print("| Unseen Domain | Rows (Real) | Throughput | Exact Leak | PII Leak | Fidelity | Corr Preserv | FK Integrity |")
    print("| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |")
    for name, fn in [
        ("E-Commerce (2 tables)", gen_ecommerce),
        ("Banking (2 tables)", gen_banking),
        ("Clinical Trials (2 tables)", gen_clinical),
    ]:
        data = fn()
        n_rows = sum(len(v) for v in data.values())
        t0 = time.perf_counter()
        synth, info = synthesize_tables(data, scale=1.0, seed=42)
        elapsed = time.perf_counter() - t0
        audit = audit_tables(data, synth, schema_info=info)
        s = audit["summary"]
        rps = int(round(n_rows / max(elapsed, 1e-6)))
        print(
            f"| {name} | {n_rows:,} | {rps:,} rows/s | "
            f"**{s['exact_row_leakage_pct']:.2f}%** | **{s['pii_token_leakage_pct']:.2f}%** | "
            f"**{s['statistical_fidelity_pct']:.1f}%** | **{s['correlation_preservation_pct']:.1f}%** | "
            f"**{s['fk_integrity_pct']:.1f}%** |"
        )


if __name__ == "__main__":
    main()
