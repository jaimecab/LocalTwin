# LocalTwin

> **Open-source, 100% client-side alternative to Tonic.ai & Gretel.ai.**
> Drop `.csv`, `.tsv`, `.json`, or `.xlsx` production exports in your browser (or run the **zero-dependency Python CLI** in CI/CD) → auto-detect **multilingual PII, embedded free-text PII, & multi-table PK/FK relationships** → synthesize a statistically faithful **Rank Gaussian Copula** digital twin → download a **heuristic SHA-256 Privacy & Fidelity Audit Certificate**. **Zero uploads. Zero external dependencies. Apache-2.0. Not formal `(ε, δ)`-DP.**

## ⚡ Try Live in Your Browser (Zero Install — Works Offline)

👉 **[Launch LocalTwin Live Demo → https://jaimecab.github.io/LocalTwin/](https://jaimecab.github.io/LocalTwin/)**

![License](https://img.shields.io/badge/license-Apache--2.0-blue)
![Release](https://img.shields.io/badge/release-v0.2.0-emerald)
![Dependencies](https://img.shields.io/badge/python%20deps-0%20(stdlib%20only)-cyan)
![Privacy](https://img.shields.io/badge/network%20calls-0%20(100%25%20client--side)-10b981)
![Throughput](https://img.shields.io/badge/speed-90k%E2%80%93101k%20rows%2Fs-amber)

![LocalTwin Live Demo — Privacy & Fidelity Audit, PII Radar, Real vs Synthetic, Healthcare HIPAA](assets/demo.gif)

| Demo Correlation Preservation (96.8%–98.2% on unseen hold-out) | PII Radar & Schema Map (Auto PK/FK + Disjoint Fake Tokens) |
| :---: | :---: |
| ![LocalTwin Audit Dashboard](assets/hero-demo.png) | ![LocalTwin PII Radar](assets/pii-radar.png) |

---

## Why LocalTwin?

Enterprise synthetic data tools (Tonic.ai, Gretel.ai, MOSTLY AI) cost **$15k–$50k+/year** or require heavy PyTorch/GPU clusters and complex Docker deployments just to seed staging databases safely for GDPR/HIPAA compliance.

**LocalTwin runs instantly anywhere — inside a single browser tab or pure Python 3.10+ stdlib:**
- **Multilingual PII Radar & Embedded-Text Scanner:** Detects EN/ES/FR/DE/PT/IT headers (`email`, `nombre`, `prenom`, `observaciones`, `phone`, `iban`, `credit_card`, `ssn_dni`, `ipv4`, `address`, `date`, `uuid_id`) plus embedded PII inside free text and unknown high-cardinality strings — synthesizing disjoint fake tokens (heuristic; review the schema map before sharing).
- **Rank Gaussian Copula Synthesizer:** Preserves real cross-column Pearson correlations (e.g., `seats ↔ annual_spend_eur`: `0.94 → 0.95`, `annual_spend_eur ↔ churn_risk_score`: `-0.93 → -0.93`), null rates, skewness, and integer rounding via Acklam's inverse normal CDF + Cholesky decomposition + empirical quantile interpolation.
- **Multi-Table FK Integrity (100%):** Automatically discovers `*_id` primary/foreign key hierarchies and synthesizes parent tables before children in topological order — zero orphan keys.
- **Heuristic Privacy & Fidelity Audit Certificate:** Computes **Exact-Row Leakage %**, **Full-Cell & Embedded PII Token Leakage %**, **Verbatim Text Reuse %**, **Median Nearest-Neighbor DCR**, **Exact Tied-Value KS/TVD Statistical Fidelity %**, **Correlation Preservation %**, and **FK Integrity %** — exported as a self-contained `.html` report with SHA-256 dataset fingerprints.
- **MIT-clean Browser `.xlsx` Parser:** Uses `fflate` + native `DOMParser` (zero SheetJS license risk, zero CDN calls).

---

## Verified Unseen Hold-Out Benchmark (12,000 Rows, Pure Python 3.14 Stdlib)

Reproduce with `python python/scripts/benchmark_unseen.py`:

| Unseen Domain | Rows (Real) | Throughput | Exact Leak | PII Leak | Fidelity (KS/TVD) | Corr. Preserv. | FK Integrity |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| E-Commerce (2 tables) | 5,000 | **69,236 rows/s** | **0.00%** | **0.00%** | **98.1%** | **97.8%** | **100.0%** |
| Banking (2 tables) | 5,000 | **63,477 rows/s** | **0.00%** | **0.00%** | **98.0%** | **98.2%** | **100.0%** |
| Clinical Trials (2 tables) | 2,000 | **77,703 rows/s** | **0.00%** | **0.00%** | **97.3%** | **96.8%** | **100.0%** |

---

## Comparison

| Feature | **LocalTwin (OSS)** | Tonic.ai / Gretel.ai | SDV (Python) |
| :--- | :---: | :---: | :---: |
| **Runs Directly in Browser (0 Install)** | ✅ Live GitHub Pages | ❌ Cloud / Enterprise | ❌ Heavy Python stack |
| **Zero External Python Dependencies** | ✅ Pure stdlib | ❌ | ❌ pandas/torch/scipy |
| **Multi-Table FK Integrity** | ✅ Auto-detected | ✅ | ✅ |
| **Rank Gaussian Copula Correlations** | ✅ 96.8–98.2% | ✅ | ✅ |
| **Built-In HTML Privacy Audit Cert** | ✅ SHA-256 + KPIs | ✅ Paid | ⚠️ Separate package |
| **CSV/Excel Formula Injection Guard** | ✅ Escaped | ⚠️ Varies | ❌ Manual |
| **License & Cost** | **Free (Apache-2.0)** | $$$$ Enterprise | BSL 1.1 |

---

## Quickstart

### Option 1 — Browser (Zero Install)
Open **https://jaimecab.github.io/LocalTwin/** — turn off your Wi-Fi if you want — switch between **SaaS Billing & CRM**, **Healthcare HIPAA**, **HR Payroll**, or drop your own `.csv` / `.tsv` / `.json` / `.xlsx` files.

### Option 2 — Zero-Dependency Python CLI (CI/CD & Air-Gapped Servers)
```bash
pip install git+https://github.com/jaimecab/LocalTwin.git

# Synthesize a directory of CSV/JSON or a SQLite .db file + emit HTML audit certificate
localtwin synth ./prod_export --out ./ci_synthetic --scale 1.0 --seed 42 --audit ./audit.html

# Export directly as a single SQLite database
localtwin synth ./prod_export.db --out ./synth_out --format sqlite --seed 42

# Audit any existing real vs synthetic dataset
localtwin audit ./prod_export ./ci_synthetic --json ./audit.json
```

### Run Tests & Build Web App Locally
```bash
pytest python/tests/test_localtwin.py -v
cd web && npm install && npm run build   # outputs to ../docs for GitHub Pages
```

---

## Honest Limitations & `v0.2.0` Security Changelog

### Critical `v0.2.0` Fixes (found by independent audit)
1. **Multilingual & Unknown Column Verbatim Reuse Fixed:** Earlier `v0.1.0` fell back to copying non-English headers (`nombre`, `observaciones`, `prenom`, `bemerkungen`) and embedded emails verbatim via `empirical_category`. `v0.2.0` adds EN/ES/FR/DE/PT/IT header hints, an unanchored embedded-PII scanner across all string cells, structural free-text/high-cardinality guards (`redact_free_text`, `synthetic_token`), and an independent cross-column auditor (`verbatim_text_reuse_pct`).
2. **Exact Tied-Value KS Statistic Fixed:** `_ks_statistic([1,1,1], [1,1,1])` previously returned `1.0` due to advancing one pointer per tie; `v0.2.0` advances both pointers past tied values (`0.0`).
3. **Removed Unwarranted Guarantee Language:** Certificates and UI now report **`HEURISTIC AUDIT PASSED — 0 OBSERVED REUSE (NOT FORMAL DP)`**.

### Limitations
- **Not formal `ε`-differential privacy (DP):** LocalTwin runs heuristic checks for exact-row overlap, full-cell and embedded PII token reuse, verbatim high-cardinality/free-text reuse, median DCR, KS/TVD, and Pearson correlation drift. Always review the **PII Radar & Schema** tab manually before sharing — heuristic regexes can miss domain-specific secrets, uncommon names, indirect linkage via quasi-identifiers (`dob`, `postal_code`, `age`, `gender`), or custom ID formats.
- **Univariate/Gaussian copula scope:** Excels at monotonic continuous relationships and empirical marginals across relational tables; does not learn complex free-text semantics or temporal state machines.

## What's New in `v0.3.0`

- **Conservative Structural Privacy Architecture (Python + TypeScript):**
  - Header-agnostic, **unconditional** content-driven `suspected_person_name` detector (works at ANY cardinality ≥ 1, catches repeated names in columns like `responsable`, `comercial`, `asesor`, **even if disguised under headers like `status`**!).
  - Strict `SAFE_SHORT_CODE_RE` (no `IGNORECASE` — short Title-Case names like `"Ana"`, `"Juan"`, `"John"`, `"Mary"` are never treated as safe codes).
  - Default **`strict` mode** pseudonymizes opaque/ambiguous text columns 1:1 (`pseudonym_category`) preserving exact frequency distributions with **0.00% verbatim reuse**.
  - Un-gameable independent auditor with Unicode NFKC + zero-width char stripping (`\u200b`) + whitespace collapse, reporting `suspected_entity_reuse_pct` and `unreviewed_verbatim_columns`.
- **Interactive Privacy Classification & Review Workbench** + **Inline Real vs Synth Cell Diff** (`Strict`/`Balanced` toggle, one-click `Approve Verbatim`).
- **Real-world CSV & FK fixes:** UTF-8 BOM stripping, quote-aware `,`/`;`/`\t` auto-detection, RFC 4180 quoted newlines, 6-sig-fig small float precision (`1.5e-4`), and second-pass **cyclic FK repair (100.0% FK integrity)**.
- **Test suite:** **`8/8` Python pytest PASS** + **`6/6` TS regression PASS** + 12k-row unseen benchmark (`97.3%–98.1%` fidelity, `0.00%` reuse, `100.0%` FK).

## License

Apache License 2.0 — see [LICENSE](LICENSE).
