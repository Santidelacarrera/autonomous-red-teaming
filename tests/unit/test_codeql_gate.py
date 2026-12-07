"""A successful analysis process alone must never masquerade as a clean scan."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location("codeql_results_for_test", Path(__file__).resolve().parents[2] / "scripts/check_codeql_results.py")
assert spec is not None and spec.loader is not None
module = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = module
spec.loader.exec_module(module)


def report(results: object) -> dict[str, object]:
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "CodeQL"}}, "results": results}]}


def test_zero_results_in_every_report_are_required(tmp_path: Path) -> None:
    for language in ("python", "javascript"):
        (tmp_path / (language + ".sarif")).write_text(json.dumps(report([])), encoding="utf-8")
    result = module.check_directory(tmp_path)
    assert result.status == "passed" and result.files == 2 and result.findings == 0


@pytest.mark.parametrize("level", ["error", "warning", "note", None])
def test_findings_fail_regardless_of_level_or_suppression(tmp_path: Path, level: str | None) -> None:
    (tmp_path / "result.sarif").write_text(json.dumps(report([{
        "ruleId": "fixture-rule", "level": level,
        "message": {"text": "PRIVATE-FINDING-MESSAGE"}, "suppressions": [{"kind": "external"}],
    }])), encoding="utf-8")
    result = module.check_directory(tmp_path)
    assert result.status == "failed" and result.reason == "findings-present" and result.findings == 1
    assert "PRIVATE" not in repr(result)


@pytest.mark.parametrize("payload", [
    {}, {"version": "2.1.0", "runs": []}, report("invalid"),
    {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "another-tool"}}}]},
    {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "CodeQL"}}, "invocations": [{"executionSuccessful": False}]}]},
], ids=["missing-version", "no-analysis", "invalid-results", "wrong-tool", "unsuccessful-analysis"])
def test_invalid_reports_never_pass(tmp_path: Path, payload: object) -> None:
    (tmp_path / "result.sarif").write_text(json.dumps(payload), encoding="utf-8")
    assert module.check_directory(tmp_path).reason == "missing-or-invalid-report"


def test_missing_and_oversized_reports_fail_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert module.check_directory(tmp_path).status == "failed"
    monkeypatch.setattr(module, "MAX_BYTES", 128)
    (tmp_path / "result.sarif").write_bytes(b" " * 129)
    assert module.check_directory(tmp_path).status == "failed"


@pytest.mark.parametrize("raw", [
    '{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"CodeQL"}},"results":[{"ruleId":"hidden"}],"results":[]}]}',
    '{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"CodeQL"}},"results":[],"metric":NaN}]}',
], ids=["duplicate-results-hide-findings", "nonfinite-json"])
def test_ambiguous_json_cannot_be_reported_as_a_clean_analysis(tmp_path: Path, raw: str) -> None:
    (tmp_path / "result.sarif").write_text(raw, encoding="utf-8")
    assert module.check_directory(tmp_path).reason == "missing-or-invalid-report"
