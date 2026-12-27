"""LocalTwin — Zero-dependency synthetic relational data & privacy audit engine."""

from .auditor import audit_tables
from .copula import synthesize_tables
from .exporter import render_audit_certificate_html
from .pii import detect_schema_and_relationships

__version__ = "0.2.0"

__all__ = [
    "__version__",
    "audit_tables",
    "detect_schema_and_relationships",
    "render_audit_certificate_html",
    "synthesize_tables",
]
