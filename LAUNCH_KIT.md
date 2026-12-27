# LocalTwin Launch Kit

## Show HN
- **Title A (Recommended):** `Show HN: LocalTwin – 100% client-side synthetic relational data & PII audit (Apache-2.0)`
- **Title B:** `Show HN: Open-source Tonic.ai/Gretel alternative in 94 kB of JS and zero-dep Python`
- **Title C:** `Show HN: Generate GDPR-safe multi-table synthetic twins at 100k rows/s with zero uploads`
- **URL:** `https://jaimecab.github.io/LocalTwin/`
- **First Comment:** Explain *why* (enterprise tools cost $15k-$50k/yr or need PyTorch/Docker just to seed staging DBs), highlight the live zero-install browser tab + zero-dependency Python CLI, share the real 12,000-row benchmark table (`0.00%` leak, `95.9-98.0%` KS/TVD fidelity, `96.8-98.2%` correlation preservation, `100%` FK integrity), and explicitly state the honest limitations (not formal `(ε, δ)`-DP; Gaussian copula focuses on monotonic tabular dependencies).

## Reddit
- **r/dataengineering:** Focus on CI/CD seeding, multi-table FK integrity, and zero-dependency Python CLI (`localtwin synth ./prod.db --out ./ci --audit cert.html`).
- **r/privacy / r/selfhosted:** Focus on `100% client-side · works with Wi-Fi OFF`, zero-CDN SVG charts, MIT `fflate` `.xlsx` parser, and SHA-256 compliance audit certificate.

## X / Twitter Thread Hook
"Most teams still seed staging DBs with scrubbed CSVs or pay $30k/yr for synthetic data SaaS.
I built **LocalTwin** (Apache-2.0):
- Runs 100% inside your browser tab (works w/ Wi-Fi OFF)
- Zero-dependency Python CLI at ~100k rows/s
- Rank Gaussian Copula (97-99% correlation preserved)
- 0.00% PII & row leakage + 100% FK integrity
Try it live: https://jaimecab.github.io/LocalTwin/"
