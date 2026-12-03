"""API hardening: auth-success audit dedup, pagination bounds, specific 409 codes, audit head recovery."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from art_sim.adapters.jsonl_audit_sink import JsonlDurableSecurityAuditSink
from art_sim.api.app import create_app
from art_sim.api.security import DevelopmentHeaderAuthenticator
from art_sim.api.services import ApprovalService, ScenarioCatalog, SimulationService
from art_sim.platform.health import HealthService
from art_sim.platform.sqlite import SqliteOperationalStore
from art_sim.security.audit import (
    AuditRetentionPolicy,
    InMemorySecurityAuditSink,
    SecurityAuditEvent,
    SecurityEventType,
)

OPERATOR = {"Authorization": "Bearer development:operator:alice"}
POLICY = AuditRetentionPolicy(retention_days=365, archive_after_days=90)


async def _healthy() -> None:
    """Deterministic readiness dependency."""


async def _client(tmp_path: Path, audit: InMemorySecurityAuditSink | None = None) -> TestClient:
    store = SqliteOperationalStore(tmp_path / "api.sqlite3")
    await store.initialize()
    return TestClient(
        create_app(
            SimulationService(store, ScenarioCatalog(("shadow-demo",))),
            ApprovalService(store),
            HealthService({"store": _healthy}),
            DevelopmentHeaderAuthenticator(enabled=True),
            security_audit=audit,
        )
    )


async def test_authentication_success_is_audited_once_per_token(tmp_path: Path) -> None:
    audit = InMemorySecurityAuditSink()
    client = await _client(tmp_path, audit)
    for _ in range(5):
        assert client.get("/api/v1/scenarios", headers=OPERATOR).status_code == 200
    other = {"Authorization": "Bearer development:operator:bob"}
    assert client.get("/api/v1/scenarios", headers=other).status_code == 200
    events = await audit.recent(limit=200)
    successes = [e for e in events if e.event_type is SecurityEventType.AUTHENTICATION_SUCCESS]
    assert sorted(e.subject or "" for e in successes) == ["alice", "bob"]


async def test_authentication_success_is_audited_again_after_the_window(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import art_sim.api.app as app_module

    now = [1000.0]
    monkeypatch.setattr(app_module, "monotonic", lambda: now[0])
    audit = InMemorySecurityAuditSink()
    client = await _client(tmp_path, audit)
    client.get("/api/v1/scenarios", headers=OPERATOR)
    client.get("/api/v1/scenarios", headers=OPERATOR)
    now[0] += 3601
    client.get("/api/v1/scenarios", headers=OPERATOR)
    events = await audit.recent(limit=200)
    assert sum(e.event_type is SecurityEventType.AUTHENTICATION_SUCCESS for e in events) == 2


@pytest.mark.parametrize("query", ["offset=99999999999999999999", "offset=1000001", "offset=-1", "limit=0", "limit=201"])
async def test_run_list_pagination_is_bounded_with_422(tmp_path: Path, query: str) -> None:
    client = await _client(tmp_path)
    response = client.get(f"/api/v1/simulations?{query}", headers=OPERATOR)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "INVALID_REQUEST"


async def test_cancel_without_a_cancellation_service_has_a_specific_code(tmp_path: Path) -> None:
    client = await _client(tmp_path)
    run_id = client.post("/api/v1/simulations", headers=OPERATOR, json={"scenario_id": "shadow-demo"}).json()["run_id"]
    response = client.post(f"/api/v1/simulations/{run_id}/cancel", headers=OPERATOR)
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "CANCELLATION_NOT_CONFIGURED"


def _event(subject: str) -> SecurityAuditEvent:
    return SecurityAuditEvent(
        event_type=SecurityEventType.AUTHENTICATION_FAILURE, subject=subject, request_id=f"req-{subject}", result="failed"
    )


async def test_head_recovery_reads_backwards_and_resumes_the_chain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "audit.jsonl"
    first = JsonlDurableSecurityAuditSink(path, POLICY)
    for i in range(30):
        await first.append(_event(f"user{i}"))
    expected = (first._next_seq, first._head_hash)
    with path.open("a", encoding="utf-8") as handle:
        handle.write('{"seq": 99, "hash": "torn')  # crash fragment: ignored, never rewritten
    monkeypatch.setattr(Path, "read_text", lambda *a, **k: pytest.fail("whole-file read"))
    monkeypatch.setattr("art_sim.adapters.jsonl_audit_sink._BLOCK_BYTES", 64)  # force many block hops
    recovered = JsonlDurableSecurityAuditSink(path, POLICY)
    assert (recovered._next_seq, recovered._head_hash) == expected
    assert recovered._needs_newline is True
    await recovered.append(_event("after"))
    assert json.loads(path.read_bytes().splitlines()[-1])["seq"] == expected[0]


async def test_head_recovery_of_an_empty_or_garbage_file_starts_at_genesis(tmp_path: Path) -> None:
    empty = JsonlDurableSecurityAuditSink(tmp_path / "a.jsonl", POLICY)
    assert empty._next_seq == 1
    garbage = tmp_path / "b.jsonl"
    garbage.write_bytes(b"not json\n\xff\xfe\n")
    sink = JsonlDurableSecurityAuditSink(garbage, POLICY)
    assert sink._next_seq == 1 and sink._needs_newline is False
