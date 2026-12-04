"""Offline archive publication, CLI mutation gates, redaction and recovery failure tests."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import stat
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType
from typing import Any
from uuid import uuid4

import pytest

from art_sim.detection import archive_files
from art_sim.detection.archival import (
    ArchiveEnvelope,
    RetentionReceipt,
    SecurityArchive,
    build_archive,
)
from art_sim.detection.archive_files import ArchiveFileError, read_archive_file, write_archive_file
from art_sim.detection.models import DetectionSnapshot, EventCategory, StoredEvent, TelemetryEvent


@pytest.fixture
def envelope() -> ArchiveEnvelope:
    now = datetime.now(UTC)
    old = now - timedelta(days=120)
    event = TelemetryEvent(
        event_id=uuid4(), asset_id=uuid4(), occurred_at=old, source="fixture",
        category=EventCategory.AUTHENTICATION, evidence_refs=("CONFIDENTIAL-EVIDENCE-REFERENCE",),
    )
    snapshot = DetectionSnapshot(events=(StoredEvent(
        event=event, collector_id="fixture-collector", received_at=old,
        content_sha256=hashlib.sha256(event.model_dump_json().encode()).hexdigest(),
    ),))
    return build_archive(snapshot, "org-a", now - timedelta(days=90), now)


def _load_script() -> ModuleType:
    path = Path(__file__).resolve().parents[2] / "scripts/manage_security_retention.py"
    spec = importlib.util.spec_from_file_location("manage_security_retention", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_archive_round_trip_is_private_and_refuses_overwrite(
    tmp_path: Path, envelope: ArchiveEnvelope
) -> None:
    path = tmp_path / "archive.json"
    verified, archive = write_archive_file(path, envelope, "org-a")
    assert verified == envelope
    assert archive.selection.counts == {"events": 1, "detections": 0, "incidents": 0}
    assert read_archive_file(path, "org-a") == (verified, archive)
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    original = path.read_bytes()
    with pytest.raises(ArchiveFileError):
        write_archive_file(path, envelope, "org-a")
    assert path.read_bytes() == original
    assert list(tmp_path.iterdir()) == [path]


@pytest.mark.parametrize("corruption", ["hash", "tenant", "empty", "directory", "large"])
def test_invalid_input_archive_is_rejected_without_contents(
    tmp_path: Path, envelope: ArchiveEnvelope, corruption: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "archive.json"
    if corruption == "directory":
        path.mkdir()
    elif corruption == "empty":
        path.touch()
    elif corruption == "large":
        monkeypatch.setattr(archive_files, "MAX_ARCHIVE_BYTES", 100)
        path.write_bytes(b"x" * 101)
    else:
        content = envelope.model_dump()
        if corruption == "hash":
            content["sha256"] = "0" * 64
        path.write_text(json.dumps(content), encoding="utf-8")
    with pytest.raises(ArchiveFileError) as captured:
        read_archive_file(path, "other-tenant" if corruption == "tenant" else "org-a")
    assert "CONFIDENTIAL" not in str(captured.value)


def _symlink(link: Path, target: Path, *, directory: bool = False) -> None:
    try:
        link.symlink_to(target, target_is_directory=directory)
    except OSError:
        if os.name == "nt":
            pytest.skip("Windows account lacks symlink creation privilege")
        raise


def test_archive_symlinks_and_parent_symlinks_are_rejected(
    tmp_path: Path, envelope: ArchiveEnvelope
) -> None:
    actual = tmp_path / "actual.json"
    write_archive_file(actual, envelope, "org-a")
    link = tmp_path / "link.json"
    _symlink(link, actual)
    with pytest.raises(ArchiveFileError):
        read_archive_file(link, "org-a")
    with pytest.raises(ArchiveFileError):
        write_archive_file(link, envelope, "org-a")
    parent_link = tmp_path / "parent-link"
    _symlink(parent_link, tmp_path, directory=True)
    with pytest.raises(ArchiveFileError):
        write_archive_file(parent_link / "new.json", envelope, "org-a")
    assert not (tmp_path / "new.json").exists()


def test_fifo_archive_is_rejected_without_blocking(tmp_path: Path) -> None:
    mkfifo = getattr(os, "mkfifo", None)
    if mkfifo is None:
        pytest.skip("POSIX named pipes only")
    path = tmp_path / "pipe"
    mkfifo(path)
    with pytest.raises(ArchiveFileError):
        read_archive_file(path, "org-a")


class _Store:
    def __init__(self, snapshot: DetectionSnapshot) -> None:
        self.current = snapshot
        self.calls: list[str] = []
        self.held = False
        self.fail_commit = False
        self.path: Path | None = None

    @asynccontextmanager
    async def lock(self, organization: str) -> AsyncIterator[None]:
        assert organization == "org-a"
        self.held = True
        self.calls.append("lock")
        try:
            yield
            if self.fail_commit:
                raise RuntimeError("postgresql://secret:DO-NOT-PRINT@database/private")
            self.calls.append("commit")
        finally:
            self.held = False

    async def snapshot(self, organization: str) -> DetectionSnapshot:
        assert self.held and organization == "org-a"
        self.calls.append("snapshot")
        return self.current

    async def prune(
        self, organization: str, envelope: ArchiveEnvelope, archive: SecurityArchive, now: datetime
    ) -> RetentionReceipt:
        assert self.held
        assert self.path is not None
        assert read_archive_file(self.path, organization) == (envelope, archive)
        self.calls.append("prune")
        return self._receipt("prune", envelope, archive, now)

    async def restore(
        self, organization: str, envelope: ArchiveEnvelope, archive: SecurityArchive, now: datetime
    ) -> RetentionReceipt:
        assert self.held and organization == "org-a"
        self.calls.append("restore")
        return self._receipt("restore", envelope, archive, now)

    @staticmethod
    def _receipt(action: Any, envelope: ArchiveEnvelope, archive: SecurityArchive, now: datetime) -> RetentionReceipt:
        return RetentionReceipt(action=action, archive_sha256=envelope.sha256,
                                before_sha256="a" * 64, after_sha256="b" * 64,
                                recorded_at=now, actor="maintenance",
                                events=len(archive.selection.event_ids),
                                detections=len(archive.selection.detection_ids),
                                incidents=len(archive.selection.incident_ids))


class _Pool:
    closed = False

    async def close(self) -> None:
        self.closed = True


@pytest.fixture
def cli(
    monkeypatch: pytest.MonkeyPatch, envelope: ArchiveEnvelope
) -> tuple[ModuleType, _Store, _Pool]:
    script = _load_script()
    archive = SecurityArchive.model_validate_json(envelope.content)
    store, pool = _Store(archive.snapshot), _Pool()

    async def build() -> tuple[_Store, _Pool]:
        return store, pool

    monkeypatch.setattr(script, "_build_store", build)
    return script, store, pool


@pytest.mark.parametrize("action", ["plan", "archive", "prune", "restore"])
def test_every_command_is_nonmutating_without_apply(
    cli: tuple[ModuleType, _Store, _Pool], tmp_path: Path, envelope: ArchiveEnvelope,
    capsys: pytest.CaptureFixture[str], action: str,
) -> None:
    script, store, pool = cli
    path = tmp_path / "archive.json"
    if action in {"prune", "restore"}:
        write_archive_file(path, envelope, "org-a")
    arguments = [action, "--organization", "org-a"]
    if action != "plan":
        arguments += ["--archive", str(path)]
    assert script.main(arguments) == 0
    assert pool.closed
    assert "prune" not in store.calls and "restore" not in store.calls
    if action in {"plan", "archive"}:
        assert not path.exists()
    output = json.loads(capsys.readouterr().out)
    assert not output["applied"] and output["mode"] == "dry-run"
    assert "CONFIDENTIAL-EVIDENCE-REFERENCE" not in json.dumps(output)


def test_archive_apply_verifies_file_before_prune_and_emits_after_commit(
    cli: tuple[ModuleType, _Store, _Pool], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    script, store, pool = cli
    path = tmp_path / "archive.json"
    store.path = path
    assert script.main(["archive", "--organization", "org-a", "--archive", str(path), "--apply"]) == 0
    assert store.calls == ["lock", "snapshot", "prune", "commit"]
    assert path.is_file() and pool.closed
    output = json.loads(capsys.readouterr().out)
    assert output["receipt"]["action"] == "prune" and output["applied"]
    assert "CONFIDENTIAL-EVIDENCE-REFERENCE" not in json.dumps(output)


@pytest.mark.parametrize("failure", ["sync", "reopen", "existing", "commit"])
def test_failed_export_never_prunes_and_failed_commit_never_reports_success(
    cli: tuple[ModuleType, _Store, _Pool], tmp_path: Path, capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch, failure: str,
) -> None:
    script, store, pool = cli
    path = tmp_path / "archive.json"
    store.path = path

    def fail(*args: Any, **kwargs: Any) -> Any:
        raise OSError("DO-NOT-PRINT")

    if failure == "sync":
        monkeypatch.setattr(os, "fsync", fail)
    elif failure == "reopen":
        monkeypatch.setattr(archive_files, "_read", fail)
    elif failure == "existing":
        path.write_text("existing-recovery-data", encoding="utf-8")
    else:
        store.fail_commit = True
    assert script.main(["archive", "--organization", "org-a", "--archive", str(path), "--apply"]) == 2
    output = capsys.readouterr()
    assert not output.out
    assert "DO-NOT-PRINT" not in output.err and "postgresql://" not in output.err
    assert pool.closed
    if failure != "commit":
        assert "prune" not in store.calls
    if failure == "existing":
        assert path.read_text(encoding="utf-8") == "existing-recovery-data"
    assert not list(tmp_path.glob("*.tmp"))


@pytest.mark.parametrize("action", ["prune", "restore"])
def test_existing_archive_apply_uses_organization_locked_adapter(
    cli: tuple[ModuleType, _Store, _Pool], tmp_path: Path, envelope: ArchiveEnvelope,
    capsys: pytest.CaptureFixture[str], action: str,
) -> None:
    script, store, pool = cli
    path = tmp_path / "archive.json"
    write_archive_file(path, envelope, "org-a")
    store.path = path
    assert script.main([action, "--organization", "org-a", "--archive", str(path), "--apply"]) == 0
    assert store.calls == ["lock", action, "commit"] and pool.closed
    assert json.loads(capsys.readouterr().out)["receipt"]["action"] == action


def test_argument_and_database_failures_never_echo_sensitive_values(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    script = _load_script()
    with pytest.raises(SystemExit) as error:
        script.main(["--organization", "org-a", "--dsn", "postgresql://secret:DO-NOT-PRINT@db"])
    assert error.value.code == 2
    assert "DO-NOT-PRINT" not in capsys.readouterr().err
    monkeypatch.delenv("ART_SECURITY_MAINTENANCE_DSN", raising=False)
    monkeypatch.setenv("ART_DATABASE_DSN", "postgresql://must-not-fall-back")
    assert script.main(["--organization", "org-a"]) == 2
    output = capsys.readouterr()
    assert not output.out and "postgresql://" not in output.err


@pytest.mark.parametrize("arguments", [
    ["plan", "--organization", "org-a", "--apply"],
    ["archive", "--organization", "org-a", "--apply"],
    ["--organization", "org-a", "--retention-days", "7"],
    ["--organization", "bad tenant"],
])
def test_invalid_mutation_requests_fail_before_building_adapters(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], arguments: list[str]
) -> None:
    script = _load_script()

    async def forbidden() -> Any:
        pytest.fail("Invalid arguments must fail before opening adapters")

    monkeypatch.setattr(script, "_build_store", forbidden)
    assert script.main(arguments) == 2
    assert not capsys.readouterr().out


@pytest.mark.parametrize("fail_health", [True, False])
def test_factory_uses_dedicated_coordinator_pool_and_closes_on_health_failure(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], fail_health: bool
) -> None:
    from art_sim.adapters import postgres_detection_maintenance

    script = _load_script()
    pool = _Pool()
    observed: list[str] = []
    monkeypatch.setenv("ART_SECURITY_MAINTENANCE_DSN", "postgresql://maintenance:DO-NOT-PRINT@db")
    monkeypatch.setenv("ART_DATABASE_DSN", "postgresql://must-never-fall-back")

    class HealthStore(_Store):
        async def health_check(self) -> None:
            observed.append("health")
            if fail_health:
                raise RuntimeError("postgresql://secret:DO-NOT-PRINT@db")

    store = HealthStore(DetectionSnapshot())

    async def create_pool(dsn: str, *, min_size: int, max_size: int) -> _Pool:
        assert dsn == os.environ["ART_SECURITY_MAINTENANCE_DSN"]
        assert (min_size, max_size) == (1, 1)
        observed.append("coordinator-pool")
        return pool

    def create_store(supplied_pool: _Pool) -> _Store:
        assert supplied_pool is pool
        return store

    monkeypatch.setattr(script, "create_coordinator_pool", create_pool)
    monkeypatch.setattr(postgres_detection_maintenance, "PostgresDetectionMaintenanceStore", create_store)
    assert script.main(["--organization", "org-a"]) == (2 if fail_health else 0)
    assert pool.closed and observed == ["coordinator-pool", "health"]
    output = capsys.readouterr()
    assert "DO-NOT-PRINT" not in output.out + output.err
    if fail_health:
        assert not output.out and not store.calls
