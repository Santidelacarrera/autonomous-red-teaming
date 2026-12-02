"""``scripts/run_retention_job.py --execute`` must fail closed without a durable audit sink."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "run_retention_job.py"


def _load_script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("run_retention_job", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_execute_without_audit_sink_exits_nonzero(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("ART_AUDIT_PATH", raising=False)
    monkeypatch.delenv("ART_DATABASE_DSN", raising=False)  # would fail later if the guard were skipped
    assert _load_script().main(["--execute"]) == 2
    assert "ART_AUDIT_PATH" in capsys.readouterr().err
