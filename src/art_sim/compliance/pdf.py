"""Dependency-free PDF rendering of the control-evidence report.

A small, deterministic PDF 1.4 writer: standard-14 Helvetica fonts (no embedding, no images, no
scripts, no links, no JavaScript), text laid out with the published Helvetica advance widths and
wrapped to the page. Keeping it in-tree avoids a PDF library (and its transitive supply chain) for a
text document, and a PDF with no active content cannot carry a payload.

The text is exactly what :func:`art_sim.compliance.render.render_markdown` presents: evidence
availability, never a verdict. Characters outside Latin-1 are replaced by ``?`` rather than being
silently dropped or mis-encoded.
"""

from __future__ import annotations

from art_sim.compliance.models import ComplianceReport, ControlStatus

_LABEL = {
    ControlStatus.EVIDENCE_AVAILABLE: "evidence available",
    ControlStatus.PARTIAL_EVIDENCE: "partial evidence",
    ControlStatus.NO_EVIDENCE: "no evidence",
    ControlStatus.OUT_OF_PLATFORM_SCOPE: "out of platform scope",
}

PAGE_WIDTH, PAGE_HEIGHT = 595, 842  # A4 in points
MARGIN = 50
BODY = 9.0
LEADING = 12.5

# Helvetica advance widths per 1000 em for codes 32..126 (Adobe core-14 AFM).
_W = (
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278,
    556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556,
    1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778,
    667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556,
    333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556,
    556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
)


def _clean(text: str) -> str:
    """Latin-1 only, printable only; everything else becomes ``?``."""
    out: list[str] = []
    for ch in text:
        out.append(ch if 32 <= ord(ch) <= 126 or 161 <= ord(ch) <= 255 else "?")
    return "".join(out)


def _width(text: str, size: float, bold: bool) -> float:
    total = sum(_W[ord(c) - 32] if 32 <= ord(c) <= 126 else 556 for c in text)
    return total * size / 1000.0 * (1.06 if bold else 1.0)


def _escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _wrap(text: str, size: float, bold: bool, max_width: float) -> list[str]:
    words = _clean(text).split()
    lines: list[str] = []
    current = ""
    for word in words:
        # A single token longer than the line (a long hash, a path) is hard-split, never overflowed.
        while _width(word, size, bold) > max_width:
            cut = len(word)
            while cut > 1 and _width(word[:cut], size, bold) > max_width:
                cut -= 1
            if current:
                lines.append(current)
                current = ""
            lines.append(word[:cut])
            word = word[cut:]
        candidate = word if not current else f"{current} {word}"
        if _width(candidate, size, bold) <= max_width:
            current = candidate
        else:
            lines.append(current)
            current = word
    if current or not lines:
        lines.append(current)
    return lines


class Layout:
    """Accumulates positioned text lines per page."""

    def __init__(self) -> None:
        self.pages: list[list[tuple[float, float, str, bool, float]]] = [[]]
        self.y: float = float(PAGE_HEIGHT - MARGIN)

    def _room(self, needed: float) -> None:
        if self.y - needed < MARGIN + 18:
            self.pages.append([])
            self.y = float(PAGE_HEIGHT - MARGIN)

    def text(self, text: str, *, size: float = BODY, bold: bool = False, indent: float = 0, gap_after: float = 0) -> None:
        for line in _wrap(text, size, bold, PAGE_WIDTH - 2 * MARGIN - indent):
            self._room(LEADING)
            self.pages[-1].append((MARGIN + indent, self.y, line, bold, size))
            self.y -= LEADING if size <= BODY else size * 1.35
        self.y -= gap_after


def _layout(report: ComplianceReport) -> Layout:
    lay = Layout()
    lay.text("Control evidence report", size=16, bold=True, gap_after=4)
    lay.text(f"Generated: {report.generated_at.isoformat()}", gap_after=6)
    for disclaimer in report.disclaimers:
        lay.text(disclaimer, indent=8, gap_after=2)
    if not report.test_results_supplied:
        lay.text(
            "No test execution results were supplied: test evidence shows the test exists, not that it passed.",
            indent=8,
        )
    lay.y -= 8
    lay.text("Summary", size=12, bold=True, gap_after=3)
    for framework, counts in report.summary.items():
        cells = ", ".join(f"{_LABEL[s]}: {counts[s.value]}" for s in ControlStatus)
        lay.text(f"{framework}  -  {cells}", indent=8)
    current = None
    for assessment in report.assessments:
        if assessment.framework is not current:
            current = assessment.framework
            lay.y -= 8
            lay.text(str(assessment.framework.value), size=12, bold=True, gap_after=3)
        lay.text(f"{assessment.control_id}  {assessment.title}  [{_LABEL[assessment.status]}]", bold=True)
        if assessment.gaps:
            for gap in assessment.gaps:
                lay.text(f"- {gap}", indent=14)
        else:
            lay.text("- no open gaps recorded", indent=14)
        lay.y -= 3
    return lay


def render_pdf(report: ComplianceReport) -> bytes:
    """Return the report as a valid, self-contained, deterministic PDF document."""
    return build_pdf(_layout(report))


def build_pdf(lay: Layout) -> bytes:
    """Serialize any laid-out text document as a PDF with no active content."""
    total = len(lay.pages)
    objects: list[bytes] = []

    def add(body: bytes) -> int:
        objects.append(body)
        return len(objects)

    add(b"<< /Type /Catalog /Pages 2 0 R >>")  # 1
    add(b"")  # 2 placeholder (Pages), filled once page ids are known
    add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")  # 3
    add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")  # 4
    page_ids: list[int] = []
    for number, page in enumerate(lay.pages, start=1):
        ops: list[str] = ["BT"]
        for x, y, line, bold, size in page:
            ops.append(f"/{'F2' if bold else 'F1'} {size:.1f} Tf 1 0 0 1 {x:.2f} {y:.2f} Tm ({_escape(line)}) Tj")
        footer = f"Page {number} of {total}"
        ops.append(f"/F1 8.0 Tf 1 0 0 1 {PAGE_WIDTH - MARGIN - _width(footer, 8.0, False):.2f} {MARGIN - 20:.2f} Tm ({footer}) Tj")
        ops.append("ET")
        stream = "\n".join(ops).encode("latin-1")
        content_id = add(b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream")
        page_ids.append(
            add(
                (
                    f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_WIDTH} {PAGE_HEIGHT}] "
                    f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {content_id} 0 R >>"
                ).encode()
            )
        )
    kids = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects[1] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>".encode()

    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = []
    for index, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += f"{index} 0 obj\n".encode() + body + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode()
    for offset in offsets:
        out += f"{offset:010d} 00000 n \n".encode()
    out += f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    return bytes(out)
