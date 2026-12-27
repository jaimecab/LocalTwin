"""Zero-dependency CLI for LocalTwin (`localtwin synth` & `localtwin audit`)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .auditor import audit_tables
from .copula import synthesize_tables
from .exporter import (
    fingerprint_tables,
    load_tables_from_path,
    render_audit_certificate_html,
    save_tables,
)


def cmd_synth(args: argparse.Namespace) -> int:
    src = Path(args.input)
    if not src.exists():
        print(f"Error: input path not found: {src}", file=sys.stderr)
        return 1
    tables = load_tables_from_path(src)
    if not tables:
        print("Error: no supported tables (.csv, .tsv, .json, .db) found.", file=sys.stderr)
        return 1

    allow_cols = {c.strip() for c in args.allow_verbatim.split(",") if c.strip()} if args.allow_verbatim else set()
    synth_tables, schema_info = synthesize_tables(
        tables,
        scale=args.scale,
        seed=args.seed,
        privacy_mode=args.privacy_mode,
        allow_verbatim_columns=allow_cols,
    )
    written = save_tables(synth_tables, Path(args.out), fmt=args.format)
    audit = audit_tables(tables, synth_tables, schema_info=schema_info, allow_verbatim_columns=allow_cols)

    if args.audit:
        cert_html = render_audit_certificate_html(
            audit,
            real_sha256=fingerprint_tables(tables),
            synth_sha256=fingerprint_tables(synth_tables),
            seed=args.seed,
        )
        Path(args.audit).write_text(cert_html, encoding="utf-8")

    s = audit["summary"]
    print(f"Synthesized {len(synth_tables)} table(s) ({s['total_synth_rows']} rows) -> {args.out}")
    print(f"  Written: {[p.name for p in written]}")
    print(
        f"  Audit: exact_leak={s['exact_row_leakage_pct']}% | pii_leak={s['pii_token_leakage_pct']}% "
        f"| entity_reuse={s['suspected_entity_reuse_pct']}% | unreviewed_verbatim={len(s['unreviewed_verbatim_columns'])} "
        f"| fidelity={s['statistical_fidelity_pct']}% | corr={s['correlation_preservation_pct']}% "
        f"| fk_integrity={s['fk_integrity_pct']}%"
    )
    return 0 if (s["pass_privacy"] and s["pass_integrity"]) else 2


def cmd_audit(args: argparse.Namespace) -> int:
    real_t = load_tables_from_path(Path(args.real))
    synth_t = load_tables_from_path(Path(args.synth))
    allow_cols = {c.strip() for c in args.allow_verbatim.split(",") if c.strip()} if args.allow_verbatim else set()
    audit = audit_tables(real_t, synth_t, allow_verbatim_columns=allow_cols)
    if args.json:
        Path(args.json).write_text(json.dumps(audit, indent=2), encoding="utf-8")
    print(json.dumps(audit["summary"], indent=2))
    return 0 if audit["summary"]["pass_privacy"] else 2


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="localtwin",
        description="LocalTwin — Zero-dependency relational synthetic data generator & privacy auditor (Apache-2.0).",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_s = sub.add_parser("synth", help="Synthesize relational synthetic twin dataset from CSV/JSON/SQLite")
    p_s.add_argument("input", help="Input file or directory (.csv, .tsv, .json, .db)")
    p_s.add_argument("--out", required=True, help="Output directory")
    p_s.add_argument("--format", choices=["csv", "json", "sqlite"], default="csv")
    p_s.add_argument("--scale", type=float, default=1.0, help="Row count multiplier (default 1.0)")
    p_s.add_argument("--seed", type=int, default=42, help="Deterministic PRNG seed")
    p_s.add_argument("--privacy-mode", choices=["strict", "balanced"], default="strict", help="Strict pseudonymizes ambiguous text columns by default")
    p_s.add_argument("--allow-verbatim", default="", help="Comma-separated column names approved for verbatim empirical sampling")
    p_s.add_argument("--audit", default="", help="Optional path to write HTML audit certificate")
    p_s.set_defaults(func=cmd_synth)

    p_a = sub.add_parser("audit", help="Audit real vs synthetic datasets for leakage and fidelity")
    p_a.add_argument("real", help="Real dataset file or directory")
    p_a.add_argument("synth", help="Synthetic dataset file or directory")
    p_a.add_argument("--allow-verbatim", default="", help="Comma-separated column names approved for verbatim empirical sampling")
    p_a.add_argument("--json", default="", help="Optional path to write JSON audit report")
    p_a.set_defaults(func=cmd_audit)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
