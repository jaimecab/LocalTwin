# LocalTwin `v0.3.0` — Distribution & Launch Kit

Prepared for **Week 3** of the staggered launch calendar. Review manually before posting — never post automated spam.

## Core Positioning

> **One-liner:** Zero-install browser app + zero-dependency Python stdlib CLI that synthesizes relational CSV/JSON/SQLite datasets with Rank Gaussian Copula, 100% FK integrity, conservative structural privacy guards, and an auditable HTML report — Apache-2.0, zero uploads.

**Live Demo:** https://jaimecab.github.io/LocalTwin/
**Repo & Release:** https://github.com/jaimecab/LocalTwin/releases/tag/v0.3.0

---

## 1. `r/dataengineering` (Primary — Engineering Deep-Dive, Not Product Pitch)

**Title:** `How our own adversarial audit broke our synthetic-data privacy check twice (and the structural fix we shipped in Apache-2.0)`
**Body focus (disclose authorship explicitly):**
- Share the real engineering lessons honestly:
  1. Initial v0.1 bug: English-only hints missed Spanish `nombre`/`observaciones` with embedded emails, and `_ks_statistic([1,1,1],[1,1,1])` returned `1.0`.
  2. Round-2 audit bug: low-cardinality repeated human names (3 unique names across 100 rows in `responsable`, `comercial`, `asesor`) bypassed a `distinct_count > 12` gate and returned `pass_privacy=True`!
  3. Additional black-box bypasses caught: `IGNORECASE` short-code regex letting `"Ana"`/`"John"`/`"Mary"` through, renamed `status` header disguising real names, and zero-width space (`\u200b`) evasion in leakage comparison.
- Show the structural fix in **`LocalTwin v0.3.0`** (Python stdlib + TypeScript): header-agnostic unconditional person-name detection at any cardinality ≥ 1, conservative default `strict` mode with bijective 1:1 `pseudonym_category` (preserves frequencies with `0.00%` reuse), NFKC + ZWSP-safe independent auditor, cyclic FK second-pass repair (`100.0%` integrity), 6-sig-fig small float precision, and EU BOM/`;`/RFC-4180 CSV parser.
- Share exact honest positioning: **NOT formal `(ε, δ)` differential privacy** — heuristic audit only. Built as a lightweight, actively maintained Apache-2.0 alternative now that `Neosync` is archived/read-only and `SDV` uses `BSL 1.1` (with heavy ML dependencies).
- Reproducible stats: `8/8 pytest`, `6/6 TS parity tests`, 12k-row unseen benchmark (`97.3%–98.1%` fidelity, `96.8%–98.2%` corr., `0.00%` reuse, `100.0%` FK, `51k–70k rows/s`).

---

## 2. Show HN (Secondary Option)

**Title Options:**
1. `Show HN: LocalTwin – Zero-dep Python & browser relational synthetic data (Apache-2.0)`
2. `Show HN: Conservative browser-local CSV/SQLite synthesizer with inline diff & audit report`
3. `Show HN: Replacing archived Neosync / heavy SDV setups for simple FK-safe staging seeds`

---

## 3. X / LinkedIn Short Thread

- **Post 1 (attach `assets/diff-viewer.png`):** Need realistic staging seeds without leaking production names, emails, or foreign-key integrity? **LocalTwin `v0.3.0`** (Apache-2.0) runs 100% in your browser OR via zero-dep Python stdlib CLI: https://jaimecab.github.io/LocalTwin/
- **Post 2 (attach `assets/pii-radar.png`):** Why `v0.3.0` is conservative by default: header-agnostic detection catches repeated names even in low-cardinality or disguised (`status`) columns, pseudonymizes ambiguous text 1:1, and strips zero-width Unicode (`\u200b`) in the independent auditor.
- **Post 3:** Honest note: this is a heuristic audit (not formal DP), and doesn't replace SDV/CTGAN for deep ML training. It *does* handle EU `;` CSVs, BOM, cyclic FKs (`100%`), and runs at `51k–70k rows/s` with 0 external Python deps: https://github.com/jaimecab/LocalTwin

---

## 4. Likely Objections & Crisp Answers

- **"Is this formally differentially private?"** — **No.** The UI and HTML audit certificate explicitly state *HEURISTIC AUDIT — NOT FORMAL DP*.
- **"Why not just use SDV or Neosync?"** — `SDV` is `BSL 1.1` with a heavy ML stack (great for ML training, overkill for fast CI seeds). `Neosync` was acquired and archived/read-only in 2025. `LocalTwin` fills the lightweight Apache-2.0 / 0-dep gap.
- **"What if a real categorical column gets pseudonymized?"** — Switch it to `Approve Verbatim` in the interactive **Review & Schema Workbench** (or pass `--allow-verbatim col1,col2` in the CLI).
