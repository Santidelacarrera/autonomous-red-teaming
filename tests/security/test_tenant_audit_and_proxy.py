"""Audit findings A1 and A2.

A1: the admin security view and every audit sink must expose only the caller's tenant.
A2: per-address rate limiting must key on the real client behind a trusted proxy, ignore the
forged left side of X-Forwarded-For, and a per-user budget must not depend on the address.
"""

from __future__ import annotations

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
from art_sim.security.audit_chain import verify_audit_log
from art_sim.security.client_ip import client_address
from art_sim.security.config import SecuritySettings
from art_sim.security.rate_limit import InMemoryRateLimiter
from art_sim.worker.fixtures import shadow_scenario_catalog

POLICY = AuditRetentionPolicy(retention_days=365, archive_after_days=90)
TENANT_A_ADMIN = {"Authorization": "Bearer development:admin:root-a#tenant-a"}
TENANT_B_ADMIN = {"Authorization": "Bearer development:admin:root-b#tenant-b"}
TENANT_B_USER = {"Authorization": "Bearer development:operator:carol-b#tenant-b"}
# The per-address bucket counts authentication failures only, so these tests exercise it with a bad token.
BAD_TOKEN = {"Authorization": "Bearer not-a-valid-token"}


async def _healthy() -> None:
    """Deterministic readiness dependency."""


async def _client(
    tmp_path: Path,
    settings: SecuritySettings | None = None,
    audit: InMemorySecurityAuditSink | None = None,
) -> TestClient:
    store = SqliteOperationalStore(tmp_path / "t.sqlite3")
    await store.initialize()
    scenarios = shadow_scenario_catalog()
    app = create_app(
        SimulationService(store, ScenarioCatalog(tuple(s.scenario_id for s in scenarios))),
        ApprovalService(store),
        HealthService({"store": _healthy}),
        DevelopmentHeaderAuthenticator(enabled=True),
        security_settings=settings,
        rate_limiter=InMemoryRateLimiter(),
        security_audit=audit or InMemorySecurityAuditSink(),
    )
    return TestClient(app)


# ------------------------------------------------------------------------------------ A1
async def test_security_status_shows_only_the_callers_tenant(tmp_path: Path) -> None:
    client = await _client(tmp_path)
    created = client.post("/api/v1/simulations", headers=TENANT_B_USER, json={"scenario_id": "shadow-demo"})
    assert created.status_code == 202
    foreign_run = created.json()["run_id"]
    assert client.get("/api/v1/identity", headers=TENANT_A_ADMIN).status_code == 200

    seen_by_a = client.get("/api/v1/security/status", headers=TENANT_A_ADMIN).json()["recent_events"]
    assert seen_by_a, "tenant A must still see its own activity"
    assert {e["subject"] for e in seen_by_a} == {"root-a"}
    assert all(e["organization_id"] == "tenant-a" for e in seen_by_a)
    assert foreign_run not in {e["run_id"] for e in seen_by_a}

    seen_by_b = client.get("/api/v1/security/status", headers=TENANT_B_ADMIN).json()["recent_events"]
    assert {e["subject"] for e in seen_by_b} <= {"root-b", "carol-b"}
    assert foreign_run in {e["run_id"] for e in seen_by_b}  # its own run is visible to its own tenant
    assert "root-a" not in {e["subject"] for e in seen_by_b}


async def test_unauthenticated_events_have_no_tenant_and_are_shown_to_nobody(tmp_path: Path) -> None:
    audit = InMemorySecurityAuditSink()
    client = await _client(tmp_path, audit=audit)
    assert client.get("/api/v1/identity").status_code == 401  # no credentials at all
    everything = await audit.recent(50)
    failed = [e for e in everything if e.event_type is SecurityEventType.AUTHENTICATION_FAILURE]
    assert failed and all(e.organization_id is None for e in failed)
    for headers in (TENANT_A_ADMIN, TENANT_B_ADMIN):
        events = client.get("/api/v1/security/status", headers=headers).json()["recent_events"]
        assert all(e["event_type"] != "authentication.failure" for e in events)


async def test_cross_tenant_probe_is_recorded_under_the_prober_not_the_victim(tmp_path: Path) -> None:
    client = await _client(tmp_path)
    run_id = client.post(
        "/api/v1/simulations", headers=TENANT_B_USER, json={"scenario_id": "shadow-demo"}
    ).json()["run_id"]
    assert client.get(f"/api/v1/simulations/{run_id}", headers=TENANT_A_ADMIN).status_code == 404
    victim_view = client.get("/api/v1/security/status", headers=TENANT_B_ADMIN).json()["recent_events"]
    assert all(e["result"] != "denied" for e in victim_view)  # the victim is not shown the prober's attempt
    prober_view = client.get("/api/v1/security/status", headers=TENANT_A_ADMIN).json()["recent_events"]
    assert any(e["result"] == "denied" for e in prober_view)  # the prober's own admin sees it


async def test_in_memory_sink_filters_by_organization() -> None:
    sink = InMemorySecurityAuditSink()
    for org, subject in (("org-a", "a1"), ("org-b", "b1"), ("org-a", "a2"), (None, "anon")):
        await sink.append(_event(subject, org))
    assert [e.subject for e in await sink.recent(10, organization_id="org-a")] == ["a2", "a1"]
    assert [e.subject for e in await sink.recent(10, organization_id="org-b")] == ["b1"]
    assert await sink.recent(10, organization_id="org-zzz") == ()
    assert len(await sink.recent(10)) == 4  # the unscoped read stays available to the platform


async def test_jsonl_sink_filters_scans_past_a_noisy_neighbour_and_keeps_the_chain_valid(tmp_path: Path) -> None:
    path = tmp_path / "audit" / "events.jsonl"
    sink = JsonlDurableSecurityAuditSink(path, POLICY)
    await sink.append(_event("quiet-user", "quiet-org"))
    for i in range(30):  # a noisy tenant fills the tail of the log
        await sink.append(_event(f"noisy-{i}", "noisy-org"))
    quiet = await sink.recent(5, organization_id="quiet-org")
    assert [e.subject for e in quiet] == ["quiet-user"]  # not pushed out by the neighbour
    assert len(await sink.recent(5, organization_id="noisy-org")) == 5
    assert all(e.organization_id == "noisy-org" for e in await sink.recent(50, organization_id="noisy-org"))
    assert await sink.recent(5, organization_id="nobody") == ()
    assert verify_audit_log(path).ok  # the extra field does not break the hash chain


def test_events_written_before_the_field_existed_still_parse() -> None:
    legacy = {
        "event_type": "authentication.success",
        "subject": "old-user",
        "request_id": "req-1",
        "result": "succeeded",
    }
    event = SecurityAuditEvent.model_validate(legacy)
    assert event.organization_id is None  # an old event can never match a tenant filter


@pytest.mark.parametrize("bad", ["../acme", "has space", "", "x" * 65, "a\nb"])
def test_organization_id_on_events_uses_the_tenant_id_pattern(bad: str) -> None:
    with pytest.raises(ValueError):
        _event("u", bad)


def _event(subject: str, org: str | None) -> SecurityAuditEvent:
    return SecurityAuditEvent(
        event_type=SecurityEventType.AUTHENTICATION_SUCCESS,
        subject=subject,
        organization_id=org,
        request_id=f"req-{subject}",
        result="succeeded",
    )


# ------------------------------------------------------------------------------------ A2
@pytest.mark.parametrize(
    ("peer", "header", "hops", "expected"),
    [
        ("10.0.0.9", None, 0, "10.0.0.9"),  # no trusted proxy: header absent
        ("10.0.0.9", "1.2.3.4", 0, "10.0.0.9"),  # no trusted proxy: header ignored entirely
        ("10.0.0.9", "203.0.113.7", 1, "203.0.113.7"),  # one ingress appended the client
        ("10.0.0.9", "6.6.6.6, 203.0.113.7", 1, "203.0.113.7"),  # forged left entry ignored
        ("10.0.0.9", "6.6.6.6, 203.0.113.7, 10.1.1.1", 2, "203.0.113.7"),  # two trusted hops
        ("10.0.0.9", None, 1, "10.0.0.9"),  # proxy configured but header missing -> peer
        ("10.0.0.9", "203.0.113.7", 2, "10.0.0.9"),  # fewer entries than hops -> peer, not a guess
        ("10.0.0.9", "not-an-ip", 1, "10.0.0.9"),  # malformed -> peer
        ("10.0.0.9", "<script>, 2001:db8::1", 1, "2001:db8::1"),  # IPv6 accepted
        (None, None, 0, "unknown"),
    ],
)
def test_client_address_only_trusts_the_last_n_forwarded_entries(
    peer: str | None, header: str | None, hops: int, expected: str
) -> None:
    assert client_address(peer, header, hops) == expected


def _limit_settings(**overrides: object) -> SecuritySettings:
    base: dict[str, object] = {"auth_requests_per_minute": 2, "user_requests_per_minute": 1000}
    return SecuritySettings(**{**base, **overrides})  # type: ignore[arg-type]


async def test_each_real_client_gets_its_own_bucket_behind_a_trusted_proxy(tmp_path: Path) -> None:
    client = await _client(tmp_path, _limit_settings(trusted_proxy_hops=1))
    url = "/api/v1/identity"
    statuses = [
        client.get(url, headers={**BAD_TOKEN, "X-Forwarded-For": "198.51.100.1"}).status_code
        for _ in range(3)
    ]
    assert statuses == [401, 401, 429]  # client 1 exhausted its own 2/min
    other = client.get(url, headers={**BAD_TOKEN, "X-Forwarded-For": "198.51.100.2"})
    assert other.status_code == 401  # a different client behind the same proxy is unaffected


async def test_rotating_a_forged_left_entry_does_not_reset_the_bucket(tmp_path: Path) -> None:
    client = await _client(tmp_path, _limit_settings(trusted_proxy_hops=1))
    codes = [
        client.get(
            "/api/v1/identity",
            headers={**BAD_TOKEN, "X-Forwarded-For": f"10.99.{i}.{i}, 198.51.100.50"},
        ).status_code
        for i in range(4)
    ]
    assert codes == [401, 401, 429, 429]  # the trusted right-hand entry is what counts


async def test_without_a_trusted_proxy_the_header_is_ignored_and_spoofing_buys_nothing(tmp_path: Path) -> None:
    client = await _client(tmp_path, _limit_settings(trusted_proxy_hops=0))
    codes = [
        client.get(
            "/api/v1/identity", headers={**BAD_TOKEN, "X-Forwarded-For": f"203.0.113.{i}"}
        ).status_code
        for i in range(4)
    ]
    assert codes == [401, 401, 429, 429]


async def test_per_user_budget_is_independent_of_address_and_scoped_to_the_tenant(tmp_path: Path) -> None:
    client = await _client(tmp_path, _limit_settings(auth_requests_per_minute=1000, user_requests_per_minute=2))
    url = "/api/v1/identity"
    alice_a = {"Authorization": "Bearer development:viewer:alice#tenant-a"}
    alice_b = {"Authorization": "Bearer development:viewer:alice#tenant-b"}
    bob_a = {"Authorization": "Bearer development:viewer:bob#tenant-a"}
    assert [client.get(url, headers=alice_a).status_code for _ in range(3)] == [200, 200, 429]
    assert client.get(url, headers=bob_a).status_code == 200  # another user, same tenant
    assert client.get(url, headers=alice_b).status_code == 200  # same subject name, other tenant
    limited = client.get(url, headers=alice_a)
    assert limited.status_code == 429 and limited.json()["error"]["code"] == "RATE_LIMIT_EXCEEDED"
    assert "Retry-After" in limited.headers
