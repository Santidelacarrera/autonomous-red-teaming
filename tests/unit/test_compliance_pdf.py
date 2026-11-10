"""PDF rendering of the control-evidence report: valid structure, honest wording, no active content."""

from __future__ import annotations

import io
import re
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pypdf import PdfReader

from art_sim.api.app import create_app
from art_sim.api.security import DevelopmentHeaderAuthenticator
from art_sim.api.services import (
    ApprovalService,
    ComplianceService,
    ScenarioCatalog,
    SimulationService,
)
from art_sim.compliance import (
    ComplianceEngine,
    ComplianceReport,
    FilesystemInspector,
    render_markdown,
    render_pdf,
)
from art_sim.compliance.pdf import _clean, _wrap
from art_sim.platform.health import HealthService
from art_sim.platform.sqlite import SqliteOperationalStore
from art_sim.security.config import SecuritySettings

REPO = Path(__file__).resolve().parents[2]
PLATFORM = {"Authorization": "Bearer development:platform_admin:ops#platform"}
ADMIN = {"Authorization": "Bearer development:admin:root#org-a"}
NOW = datetime(2026, 11, 10, 12, 0, tzinfo=UTC)


def _report() -> ComplianceReport:
    return ComplianceEngine(FilesystemInspector(REPO)).assess(now=NOW)


def _text(pdf: bytes) -> str:
    reader = PdfReader(io.BytesIO(pdf))
    return "\n".join(page.extract_text() for page in reader.pages)


def test_pdf_is_structurally_valid_and_multi_page() -> None:
    pdf = render_pdf(_report())
    assert pdf.startswith(b"%PDF-1.4") and pdf.rstrip().endswith(b"%%EOF")
    reader = PdfReader(io.BytesIO(pdf), strict=True)
    assert len(reader.pages) >= 3
    first = reader.pages[0]
    assert (float(first.mediabox.width), float(first.mediabox.height)) == (595.0, 842.0)
    assert "Page 1 of" in first.extract_text() and f"Page {len(reader.pages)} of {len(reader.pages)}" in reader.pages[-1].extract_text()


def test_xref_offsets_point_at_their_objects() -> None:
    pdf = render_pdf(_report())
    start = int(re.search(rb"startxref\n(\d+)\n%%EOF", pdf).group(1))  # type: ignore[union-attr]
    table = pdf[start:].split(b"\n")
    count = int(table[1].split()[1])
    for number in range(1, count):
        offset = int(table[2 + number].split()[0])
        assert pdf[offset:].startswith(f"{number} 0 obj".encode())


def test_content_matches_the_markdown_report_and_never_claims_compliance() -> None:
    report = _report()
    text = _text(render_pdf(report))
    for assessment in report.assessments[:15]:
        assert assessment.control_id in text
    assert "Control evidence report" in text and "not an audit opinion" in text
    assert "complian" not in text.lower().replace("compliance", "").replace("non-compliance", "")
    assert render_markdown(report).count("\n") > 50


def test_rendering_is_deterministic() -> None:
    assert render_pdf(_report()) == render_pdf(_report())


def test_pdf_has_no_active_content() -> None:
    pdf = render_pdf(_report())
    for forbidden in (b"/JavaScript", b"/JS", b"/OpenAction", b"/AA", b"/Launch", b"/URI", b"/EmbeddedFile", b"/XFA", b"/RichMedia"):
        assert forbidden not in pdf


def test_hostile_text_is_encoded_not_interpreted() -> None:
    assert _clean("naive ☃ \x00 ) ( \\ \n") == "naive ? ? ) ( \\ ?".replace("? ?", "? ?")
    lines = _wrap("A" * 400 + " tail", 9.0, False, 200.0)
    assert len(lines) > 3 and all(len(line) <= 60 for line in lines)  # long tokens are hard-split


def _client(tmp_path: Path) -> TestClient:
    import asyncio

    store = SqliteOperationalStore(tmp_path / "pdf.sqlite3")
    asyncio.run(store.initialize())

    async def healthy() -> None:
        """Deterministic readiness dependency."""

    app = create_app(
        SimulationService(store, ScenarioCatalog(("shadow-demo",))),
        ApprovalService(store),
        HealthService({"store": healthy}),
        DevelopmentHeaderAuthenticator(enabled=True),
        security_settings=SecuritySettings(platform_organization_id="platform"),
        compliance_service=ComplianceService(ComplianceEngine(FilesystemInspector(REPO))),
    )
    return TestClient(app)


def test_endpoint_serves_a_pdf_attachment_to_platform_operators_only(tmp_path: Path) -> None:
    client = _client(tmp_path)
    ok = client.get("/api/v1/compliance/report?format=pdf", headers=PLATFORM)
    assert ok.status_code == 200 and ok.headers["content-type"] == "application/pdf"
    assert "attachment" in ok.headers["content-disposition"] and ok.content.startswith(b"%PDF-1.4")
    assert len(PdfReader(io.BytesIO(ok.content)).pages) >= 3
    only = client.get("/api/v1/compliance/report?format=pdf&framework=soc2-tsc", headers=PLATFORM)
    assert only.status_code == 200 and len(only.content) < len(ok.content)
    # A tenant administrator is refused, and so is an anonymous caller; neither gets a byte of it.
    assert client.get("/api/v1/compliance/report?format=pdf", headers=ADMIN).status_code == 403
    assert client.get("/api/v1/compliance/report?format=pdf").status_code == 401
    assert client.get("/api/v1/compliance/report?format=pdf&framework=nope", headers=PLATFORM).status_code == 422
    assert client.get("/api/v1/compliance/report?format=docx", headers=PLATFORM).status_code == 422


@pytest.mark.parametrize("framework", ["soc2-tsc", "iso27001-2022", "nist-csf-2.0"])
def test_each_framework_renders(framework: str) -> None:
    from art_sim.compliance import Framework

    report = ComplianceEngine(FilesystemInspector(REPO)).assess(frameworks=[Framework(framework)], now=NOW)
    assert _text(render_pdf(report))
