"""Compliance evidence engine: honest statuses, no certification claims."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from art_sim.compliance import (
    Attestation,
    ComplianceEngine,
    ControlStatus,
    ExecutionResult,
    FilesystemInspector,
    Framework,
    evidence_root_from_environment,
    render_markdown,
    report_dict,
)
from art_sim.compliance.catalog import CAPABILITIES, CONTROLS
from art_sim.compliance.models import Artifact, Capability, ControlMapping, EvidenceKind

REPO = Path(__file__).resolve().parents[2]
NOW = datetime(2026, 11, 7, 12, 0, tzinfo=UTC)


class _Fake:
    def __init__(self, present: set[str]) -> None:
        self.present = present

    def inspect(self, path: str) -> tuple[bool, str | None]:
        return (path in self.present, "ab" * 32 if path in self.present else None)


def _by_id(report, fw: Framework, control_id: str):  # type: ignore[no-untyped-def]
    return next(a for a in report.assessments if a.framework is fw and a.control_id == control_id)


def test_every_catalog_artifact_exists_in_the_repository() -> None:
    """The catalog must not point at evidence that is not there."""
    inspector = FilesystemInspector(REPO)
    missing = [a.path for c in CAPABILITIES for a in c.artifacts if not inspector.inspect(a.path)[0]]
    assert missing == []


def test_catalog_is_internally_consistent() -> None:
    ids = {c.capability_id for c in CAPABILITIES}
    assert len(ids) == len(CAPABILITIES)
    assert {cid for ctl in CONTROLS for cid in ctl.capabilities} <= ids
    keys = [(c.framework, c.control_id) for c in CONTROLS]
    assert len(keys) == len(set(keys))
    assert {c.framework for c in CONTROLS} == set(Framework)


def test_unknown_capability_reference_is_rejected() -> None:
    with pytest.raises(ValueError, match="unknown capabilities"):
        ComplianceEngine(
            _Fake(set()),
            capabilities=(),
            controls=(ControlMapping(Framework.CIS, "1.1", "x", ("nope",)),),
        )


def test_operational_requirements_keep_controls_partial_until_attested() -> None:
    engine = ComplianceEngine(FilesystemInspector(REPO))
    report = engine.assess(now=NOW)
    tls = _by_id(report, Framework.SOC2, "CC6.7")
    assert tls.status is ControlStatus.PARTIAL_EVIDENCE
    assert any("edge-tls" in g for g in tls.gaps)

    attested = engine.assess(
        now=NOW,
        attestations=[Attestation("edge-tls", "ciso@example.test", NOW - timedelta(days=3), "CHG-1")],
    )
    assert _by_id(attested, Framework.SOC2, "CC6.7").status is ControlStatus.EVIDENCE_AVAILABLE


@pytest.mark.parametrize(
    "attestation",
    [
        Attestation("edge-tls", "ciso@example.test", NOW + timedelta(days=1), "CHG-1"),  # future
        Attestation("edge-tls", "ciso@example.test", NOW - timedelta(days=400), "CHG-1"),  # stale
        Attestation("edge-tls", "  ", NOW - timedelta(days=1), "CHG-1"),  # no owner
        Attestation("edge-tls", "ciso@example.test", NOW - timedelta(days=1), ""),  # no reference
    ],
)
def test_invalid_attestations_never_count(attestation: Attestation) -> None:
    report = ComplianceEngine(FilesystemInspector(REPO)).assess(now=NOW, attestations=[attestation])
    assert _by_id(report, Framework.SOC2, "CC6.7").status is ControlStatus.PARTIAL_EVIDENCE


def test_missing_artifacts_are_gaps_and_nothing_present_means_no_evidence() -> None:
    cap = Capability("c", "C", (Artifact(EvidenceKind.DESIGN, "docs/x.md", "x"),))
    ctl = ControlMapping(Framework.CIS, "1.1", "t", ("c",))
    empty = ComplianceEngine(_Fake(set()), capabilities=(cap,), controls=(ctl,)).assess(now=NOW)
    assert empty.assessments[0].status is ControlStatus.NO_EVIDENCE
    assert empty.assessments[0].gaps == ("docs/x.md: artifact missing",)
    full = ComplianceEngine(_Fake({"docs/x.md"}), capabilities=(cap,), controls=(ctl,)).assess(now=NOW)
    assert full.assessments[0].status is ControlStatus.EVIDENCE_AVAILABLE
    assert full.assessments[0].evidence[0].sha256 == "ab" * 32


def test_failed_test_run_is_a_gap_and_unsupplied_results_are_disclosed() -> None:
    engine = ComplianceEngine(FilesystemInspector(REPO))
    path = "tests/security/test_approval_controls.py"
    no_results = engine.assess(now=NOW)
    gate = _by_id(no_results, Framework.SOC2, "CC8.1")
    item = next(e for e in gate.evidence if e.ref == path)
    assert item.execution is ExecutionResult.NOT_SUPPLIED
    assert not no_results.test_results_supplied
    assert report_dict(no_results)["test_evidence_without_execution_result"] > 0  # type: ignore[operator]

    failed = engine.assess(now=NOW, test_results={path: False})
    assert any(g.endswith("test run failed") for g in _by_id(failed, Framework.SOC2, "CC8.1").gaps)
    passed = engine.assess(now=NOW, test_results={path: True})
    assert next(e for e in _by_id(passed, Framework.SOC2, "CC8.1").evidence if e.ref == path).execution is (
        ExecutionResult.PASSED
    )


def test_unmappable_and_organizational_controls_are_reported_honestly() -> None:
    report = ComplianceEngine(FilesystemInspector(REPO)).assess(now=NOW)
    assert _by_id(report, Framework.NIST_CSF, "PR.DS-01").status is ControlStatus.NO_EVIDENCE
    assert _by_id(report, Framework.CIS, "3.11").status is ControlStatus.NO_EVIDENCE
    assert _by_id(report, Framework.SOC2, "CC7.4").status is ControlStatus.OUT_OF_PLATFORM_SCOPE


def test_framework_filter_and_summary_totals() -> None:
    report = ComplianceEngine(FilesystemInspector(REPO)).assess(frameworks=[Framework.ISO27001], now=NOW)
    assert {a.framework for a in report.assessments} == {Framework.ISO27001}
    assert list(report.summary) == [Framework.ISO27001.value]
    assert sum(report.summary[Framework.ISO27001.value].values()) == len(report.assessments)


def test_path_traversal_is_treated_as_absent(tmp_path: Path) -> None:
    (tmp_path / "inside.txt").write_text("x")
    outside = tmp_path.parent / "outside.txt"
    outside.write_text("y")
    inspector = FilesystemInspector(tmp_path)
    assert inspector.inspect("inside.txt")[0] is True
    assert inspector.inspect("../outside.txt") == (False, None)


def test_rendering_never_claims_compliance() -> None:
    report = ComplianceEngine(FilesystemInspector(REPO)).assess(now=NOW)
    text = render_markdown(report).lower()
    assert "not an audit opinion" in text
    assert "no test execution results were supplied" in text
    verdict_words = ("is compliant", "fully compliant", "certified")
    assert not any(w in text.replace("not an audit opinion, attestation or certification", "") for w in verdict_words)
    payload = report_dict(report)
    assert payload["data_source"] == "repository-artifacts+operator-attestations"
    assert report_dict(report) == payload  # deterministic for a fixed clock


def test_test_evidence_without_a_supplied_result_is_a_gap_not_evidence_available() -> None:
    cap = Capability("c", "C", (Artifact(EvidenceKind.TEST, "tests/t.py", "t"),))
    ctl = ControlMapping(Framework.CIS, "1.1", "t", ("c",))
    engine = ComplianceEngine(_Fake({"tests/t.py"}), capabilities=(cap,), controls=(ctl,))
    unsupplied = engine.assess(now=NOW).assessments[0]
    assert unsupplied.status is ControlStatus.PARTIAL_EVIDENCE
    assert unsupplied.gaps == ("tests/t.py: test execution result not supplied",)
    assert engine.assess(now=NOW, test_results={"tests/t.py": True}).assessments[0].status is (
        ControlStatus.EVIDENCE_AVAILABLE
    )


def test_evidence_root_comes_from_the_environment_and_never_from_a_missing_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("ART_COMPLIANCE_EVIDENCE_ROOT", raising=False)
    assert evidence_root_from_environment() is None
    assert evidence_root_from_environment(tmp_path) == tmp_path
    assert evidence_root_from_environment(tmp_path / "absent") is None
    monkeypatch.setenv("ART_COMPLIANCE_EVIDENCE_ROOT", str(tmp_path))
    assert evidence_root_from_environment(None) == tmp_path
    monkeypatch.setenv("ART_COMPLIANCE_EVIDENCE_ROOT", str(tmp_path / "absent"))
    assert evidence_root_from_environment(tmp_path) is None  # a bad explicit root is not silently replaced
