"""``scripts/run_retention_job.py --execute`` must fail closed without a durable audit sink."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType
from typing import Any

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


class _FakeStore:
    def __init__(self, pool: object) -> None:
        del pool

    async def purge_expired_runs(self, *, older_than: object, dry_run: bool) -> int:
        return 0

    purge_expired_checkpoints = purge_expired_results = purge_expired_runs

    async def close(self) -> None:
        return None


class _FakeBroker:
    closed = False

    async def purge_dead_letter(self, *, older_than: object, dry_run: bool) -> int:
        return 0

    async def close(self) -> None:
        self.closed = True


def test_broker_url_is_resolved_from_the_credential_secret_not_the_endpoint(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from art_sim.adapters.redis_streams_broker import RedisStreamsBrokerTransport

    (tmp_path / "ART_BROKER_CREDENTIAL").write_text("redis://:pw@x:6379/1", encoding="utf-8")
    for name, value in {
        "ART_AUDIT_PATH": str(tmp_path / "audit.jsonl"),
        "ART_DATABASE_DSN": "postgresql://unused",
        "ART_SECRET_PROVIDER": "mounted",
        "ART_SECRETS_DIR": str(tmp_path),
        "ART_BROKER_CREDENTIAL_SECRET_NAME": "ART_BROKER_CREDENTIAL",
        "ART_BROKER_ENDPOINT": "rediss://must-not-be-used:6379",
        "ART_BROKER_QUEUE": "art-prod",
        "ART_SIMULATION_RETENTION_DAYS": "90",
        "ART_RESULT_RETENTION_DAYS": "90",
        "ART_CHECKPOINT_RETENTION_DAYS": "30",
        "ART_DEAD_LETTER_RETENTION_DAYS": "30",
        "ART_TELEMETRY_RETENTION_DAYS": "30",
    }.items():
        monkeypatch.setenv(name, value)
    seen: list[str] = []
    prefixes: list[str] = []
    broker = _FakeBroker()

    def _from_url(url: str, settings: Any = None, **kwargs: object) -> _FakeBroker:
        seen.append(url)
        prefixes.append(settings.key_prefix)
        return broker

    async def _pool(*args: object, **kwargs: object) -> object:
        return object()

    script = _load_script()
    monkeypatch.setattr(RedisStreamsBrokerTransport, "from_url", _from_url)
    monkeypatch.setattr(script, "create_coordinator_pool", _pool)
    monkeypatch.setattr(script, "PostgresOperationalStore", _FakeStore)

    assert script.main(["--dry-run"]) == 0
    assert seen == ["redis://:pw@x:6379/1"]
    assert prefixes == ["art-prod"]  # the DLQ is namespaced by ART_BROKER_QUEUE like the API and worker
    assert broker.closed

    monkeypatch.delenv("ART_BROKER_QUEUE")
    assert script.main(["--dry-run"]) == 2  # no queue, no way to find the right dead-letter stream
