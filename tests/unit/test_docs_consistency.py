"""Operator docs must not drift from what the code accepts or refuses (review round 10)."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _read(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def test_go_live_checklist_never_points_bas_at_a_non_loopback_database() -> None:
    # BAS refuses non-loopback DSNs (bas/lab.py require_loopback_dsn); the checklist may only name
    # the flag to say it must NOT be used against the managed database.
    for line in _read("docs/go-live-checklist.md").splitlines():
        if "--postgres-dsn" in line:
            assert "<app dsn>" not in line
            assert "ART_DATABASE_DSN" not in line
    text = " ".join(_read("docs/go-live-checklist.md").split())
    assert "python -m art_sim.bas --postgres-dsn <app dsn>" not in text
    assert "BAS refuses any non-loopback DSN" in text


def test_compliance_doc_lists_every_format_the_endpoint_accepts() -> None:
    source = _read("src/art_sim/api/app.py")
    match = re.search(r'if format not in \{([^}]*)\}:\s*\n\s*raise HTTPException\(status_code=422, detail="Unsupported report format"\)\s*\n\s*await limit\(request, f"\{identity', source)
    assert match, "compliance_report format check moved; update this test"
    formats = set(re.findall(r'"(\w+)"', match.group(1)))
    assert formats == {"json", "markdown", "pdf"}
    text = _read("docs/compliance-and-billing.md")
    assert "format=<json|markdown|pdf>" in text
    assert "PDF output is not implemented" not in text
    assert "leaves it off" not in text


def test_production_readiness_documents_expired_approval_as_a_rejected_run() -> None:
    row = next(line for line in _read("docs/production-readiness.md").splitlines() if "Approval review window" in line)
    assert "APPROVAL_EXPIRED" in row and "no state change" not in row


def test_readme_documents_every_frontend_oidc_variable_and_edge_readiness() -> None:
    readme = _read("README.md")
    names: set[str] = set()
    for path in (ROOT / "frontend" / "src").rglob("*"):
        if path.suffix in {".ts", ".tsx"} and ".test." not in path.name:
            names |= set(re.findall(r"VITE_OIDC_[A-Z_]+", path.read_text(encoding="utf-8")))
    assert {"VITE_OIDC_AUDIENCE", "VITE_OIDC_ISSUER"} <= names
    assert sorted(n for n in names if n not in readme) == []
    assert "No PostgreSQL adapter" not in readme
    assert "`/health` and `/readiness` are public" not in readme
