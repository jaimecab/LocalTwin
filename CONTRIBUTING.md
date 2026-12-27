# Contributing to LocalTwin

Contributions are welcome under **Apache-2.0**!

## Good First PRs
- Add locale-specific synthetic PII generators (UK NIN, French NIR, German Tax ID, Japanese MyNumber).
- Add Spearman rank & Cramér's V categorical correlation auditing.
- Add `.parquet` input/output option in the browser via DuckDB-Wasm (as an optional lazy-loaded plugin).
- Add CLI `--config schema.json` support to persist user-selected column strategies in CI/CD.

## Local Checks
```bash
pytest python/tests/test_localtwin.py -v
python python/scripts/benchmark_unseen.py
cd web && npm run build
```
Keep the core Python library **zero external dependencies** (Python 3.10+ stdlib only) and the browser app **100% client-side with zero CDN calls**.
