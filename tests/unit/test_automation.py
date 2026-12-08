"""Persistent intent, stable retries and explicit tenant-safe automation contracts."""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import pytest
from pydantic import SecretStr, ValidationError

from art_sim.automation import AutomationConflict, AutomationService, InMemoryAutomationStore
from art_sim.automation.cli import main, run_live
from art_sim.automation.config import destinations_from_environment
from art_sim.automation.ecs import EcsImportError, normalize_ecs
from art_sim.automation.models import (
    Destination,
    NotificationCreate,
    Schedule,
    ScheduleCreate,
    ScheduleUpdate,
)
from art_sim.automation.service import PermanentDeliveryError, send_notification
from art_sim.domain.exceptions import ConfigurationError

NOW = datetime(2026, 12, 7, 12, tzinfo=UTC)


class Clock:
    def __init__(self) -> None:
        self.now = NOW

    def __call__(self) -> datetime:
        return self.now


async def no_dispatch(org: str, scenario: str, key: str) -> object:
    return {"run_id": str(uuid4())}


def destination() -> Destination:
    return Destination(destination_id="ops", url=SecretStr("https://notifications.example.invalid/ingest"),
                       signing_secret=SecretStr("s" * 32), organizations=frozenset({"acme"}))


def notification(**updates: Any) -> NotificationCreate:
    return NotificationCreate(destination_id="ops", kind="test", reference_id=uuid4(), status="test", event_id=uuid4(), **updates)


async def test_two_workers_dispatch_each_due_occurrence_once_and_skip_missed_intervals() -> None:
    clock, store, calls = Clock(), InMemoryAutomationStore(), []

    async def dispatch(org: str, scenario: str, key: str) -> object:
        calls.append((org, key))
        await asyncio.sleep(0)
        return None

    first, second = AutomationService(store, dispatch, clock=clock), AutomationService(store, dispatch, clock=clock)
    for _ in range(3):
        await first.create_schedule("acme", ScheduleCreate(scenario_id="shadow-demo", interval_minutes=1, next_due=NOW-timedelta(days=7)))
    result = await asyncio.gather(first.tick("acme"), second.tick("acme"))
    assert sum(x["dispatched"] for x in result) == 3
    assert len(calls) == len(set(calls)) == 3
    assert all(job.next_due > NOW for job in await first.schedules("acme"))
    assert (await first.tick("acme"))["claimed"] == 0
    assert await first.schedules("foreign") == []


async def test_ambiguous_dispatch_retry_preserves_logical_id_and_masks_errors() -> None:
    clock, keys = Clock(), []

    async def dispatch(org: str, scenario: str, key: str) -> object:
        keys.append(key)
        if len(keys) == 1:
            raise RuntimeError("PRIVATE-TOKEN-AND-RESPONSE")
        return None

    service = AutomationService(InMemoryAutomationStore(), dispatch, clock=clock)
    await service.create_schedule("acme", ScheduleCreate(scenario_id="shadow-demo", interval_minutes=5, next_due=NOW))
    assert (await service.tick("acme"))["retrying"] == 1
    old = (await service.schedules("acme"))[0]
    assert old.last_error == "dispatch-failed" and "PRIVATE" not in old.model_dump_json()
    assert (await service.tick("acme"))["claimed"] == 0
    clock.now += timedelta(seconds=30)
    assert (await service.tick("acme"))["dispatched"] == 1
    assert len(keys) == 2 and keys[0] == keys[1]


async def test_dispatch_budget_disables_schedule_and_explicit_reenable_reuses_pending_id() -> None:
    clock, calls = Clock(), []

    async def failing(org: str, scenario: str, key: str) -> object:
        calls.append(key)
        raise RuntimeError("private")

    service = AutomationService(InMemoryAutomationStore(), failing, clock=clock)
    await service.create_schedule("acme", ScheduleCreate(scenario_id="shadow-demo", interval_minutes=1, next_due=NOW))
    for _ in range(5):
        await service.tick("acme")
        clock.now += timedelta(hours=1)
    old = (await service.schedules("acme"))[0]
    assert not old.enabled and len(calls) == 5
    assert (await service.tick("acme"))["claimed"] == 0
    await service.update_schedule("acme", old.job_id, ScheduleUpdate(expected_version=old.version, enabled=True))
    await service.tick("acme")
    assert len(calls) == 6 and len(set(calls)) == 1


async def test_expired_claim_cannot_overwrite_new_owner_and_configuration_requires_cas() -> None:
    clock, store = Clock(), InMemoryAutomationStore()
    service = AutomationService(store, no_dispatch, clock=clock)
    job = await service.create_schedule("acme", ScheduleCreate(scenario_id="shadow-demo", interval_minutes=1, next_due=NOW))
    first = (await store.claim("acme", "schedule", now=NOW))[0]
    with pytest.raises(AutomationConflict):
        await service.update_schedule("acme", job.job_id, ScheduleUpdate(expected_version=1, enabled=False))
    clock.now += timedelta(seconds=91)
    second = (await store.claim("acme", "schedule", now=clock.now))[0]
    assert isinstance(first.job, Schedule) and isinstance(second.job, Schedule)
    assert first.job.occurrence_id == second.job.occurrence_id
    assert not await store.finish("acme", first, first.job, now=clock.now)
    assert await store.finish("acme", second, second.job, now=clock.now)
    with pytest.raises(AutomationConflict):
        await service.update_schedule("foreign", job.job_id, ScheduleUpdate(expected_version=1, enabled=False))
    with pytest.raises(AutomationConflict):
        await service.update_schedule("acme", job.job_id, ScheduleUpdate(expected_version=99, enabled=False))


async def test_notification_idempotence_retries_exact_payload_and_does_not_leak_destination() -> None:
    clock, attempts = Clock(), []

    async def sender(dest: Destination, body: bytes, event_id: Any) -> bool:
        attempts.append((body, event_id))
        return len(attempts) > 1

    service = AutomationService(InMemoryAutomationStore(), no_dispatch, clock=clock, destinations=(destination(),), sender=sender)
    request = notification()
    first = await service.enqueue("acme", request)
    assert (await service.deliver("acme"))["retrying"] == 1
    clock.now += timedelta(seconds=30)
    assert (await service.deliver("acme"))["delivered"] == 1
    saved = await service.enqueue("acme", request)
    assert saved.job_id == first.job_id and saved.state == "delivered"
    assert attempts[0] == attempts[1]
    assert (await service.deliver("acme"))["claimed"] == 0
    assert service.destinations_public("foreign") == []
    assert "https" not in json.dumps(service.destinations_public("acme"))
    with pytest.raises(AutomationConflict):
        await service.enqueue("acme", request.model_copy(update={"status": "failed"}))
    with pytest.raises(ValueError):
        await service.enqueue("foreign", request)


async def test_nontest_notification_requires_owned_reference_and_matching_state() -> None:
    checked = []

    async def reference(org: str, kind: str, identity: Any, status: str) -> bool:
        checked.append((org, kind, status))
        return status == "open"

    service = AutomationService(InMemoryAutomationStore(), no_dispatch, destinations=(destination(),), reference_check=reference)
    base = notification().model_copy(update={"kind": "incident", "status": "closed"})
    with pytest.raises(ValueError):
        await service.enqueue("acme", base)
    await service.enqueue("acme", base.model_copy(update={"status": "open"}))
    assert checked == [("acme", "incident", "closed"), ("acme", "incident", "open")]


@pytest.mark.parametrize("status,expected", [(200, True), (204, True), (429, False), (503, False), (302, None), (401, None)])
async def test_sender_classifies_status_without_reading_untrusted_response(monkeypatch: pytest.MonkeyPatch, status: int, expected: bool | None) -> None:
    requests, reads = [], []

    class Body(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            reads.append(True)
            yield b"PRIVATE-REMOTE-BODY"

    def handle(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        stamp, digest = request.headers["X-ART-Signature"].split(",")
        valid = hmac.new(b"s" * 32, stamp[2:].encode() + b"." + request.content, hashlib.sha256).hexdigest()
        assert digest == "v1=" + valid
        return httpx.Response(status, headers={"Location": "https://foreign.invalid"}, stream=Body())

    original = httpx.AsyncClient

    def client(**kwargs: Any) -> httpx.AsyncClient:
        assert kwargs["trust_env"] is False and kwargs["follow_redirects"] is False
        return original(transport=httpx.MockTransport(handle), **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", client)
    if expected is None:
        with pytest.raises(PermanentDeliveryError):
            await send_notification(destination(), b'{"test":true}', uuid4())
    else:
        assert await send_notification(destination(), b'{"test":true}', uuid4()) is expected
    assert len(requests) == 1 and reads == []


async def test_live_cli_checks_identity_before_mutation_and_never_forwards_cookie() -> None:
    requests = []

    def handle(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        assert "Cookie" not in request.headers
        if request.url.path == "/api/v1/identity":
            return httpx.Response(200, json={"organization_id": "acme", "authentication": {"method": "oidc"}}, headers={"Set-Cookie": "private=ignored"})
        return httpx.Response(200, json={"claimed": 0})

    report = await run_live("https://api.example.invalid", "acme", "opaque", notifications=True, transport=httpx.MockTransport(handle))
    assert report["status"] == "completed"
    assert [x.url.path for x in requests] == ["/api/v1/identity", "/api/v1/automation/run-due", "/api/v1/automation/deliver"]
    requests.clear()
    assert (await run_live("https://api.example.invalid", "foreign", "opaque", notifications=False, transport=httpx.MockTransport(handle)))["status"] == "failed"
    assert len(requests) == 1


def test_default_cli_never_reads_external_state(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    def forbidden(*args: Any, **kwargs: Any) -> Any:
        pytest.fail("Default automation plan must be offline")
    monkeypatch.setattr("os.getenv", forbidden)
    monkeypatch.setattr(httpx, "AsyncClient", forbidden)
    assert main([]) == 0
    assert json.loads(capsys.readouterr().out)["mutations_attempted"] == 0


async def test_worker_reconciles_current_version_and_never_clears_a_hold() -> None:
    writes = []

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/identity":
            return httpx.Response(200, json={"organization_id": "acme", "authentication": {"method": "oidc"}})
        if request.url.path == "/api/v1/billing/state":
            return httpx.Response(200, json={"state": {"version": 8, "hold": True}})
        if request.url.path == "/api/v1/billing/reconcile":
            writes.append(json.loads(request.content))
        return httpx.Response(200, json={})

    report = await run_live("https://api.example.invalid", "acme", "opaque", notifications=False,
                            reconcile_billing=True, transport=httpx.MockTransport(handle))
    assert report["status"] == "completed"
    assert writes == [{"expected_version": 8, "clear_hold": False}]


async def test_worker_does_not_dispatch_after_failed_billing_verification() -> None:
    paths = []

    def handle(request: httpx.Request) -> httpx.Response:
        paths.append(request.url.path)
        if request.url.path == "/api/v1/identity":
            return httpx.Response(200, json={"organization_id": "acme", "authentication": {"method": "oidc"}})
        if request.url.path == "/api/v1/billing/state":
            return httpx.Response(200, json={"state": {"version": 8}})
        return httpx.Response(503)

    report = await run_live("https://api.example.invalid", "acme", "opaque", notifications=False,
                            reconcile_billing=True, transport=httpx.MockTransport(handle))
    assert report["status"] == "failed"
    assert "/api/v1/automation/run-due" not in paths


def test_destination_configuration_is_private_strict_and_optional(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ART_NOTIFICATION_DESTINATIONS_PATH", raising=False)
    assert destinations_from_environment() == ()
    path = tmp_path / "destinations.json"
    raw = {"destinations": [{"destination_id": "ops", "url": "https://notify.example.invalid/hook", "signing_secret": "s"*32, "organizations": ["acme"]}]}
    path.write_text(json.dumps(raw))
    monkeypatch.setenv("ART_NOTIFICATION_DESTINATIONS_PATH", str(path))
    assert len(destinations_from_environment()) == 1
    path.write_text('{"destinations":[],"destinations":[]}')
    with pytest.raises(ConfigurationError) as error:
        destinations_from_environment()
    assert str(path) not in str(error.value)


@pytest.mark.parametrize("url", ["http://notify.invalid", "https://u:p@notify.invalid", "https://notify.invalid:8443", "https://notify.invalid#x", "https://notify.invalid?token=secret"])
def test_destination_refuses_unsafe_authorities(url: str) -> None:
    with pytest.raises(ValidationError):
        Destination(destination_id="ops", url=SecretStr(url), signing_secret=SecretStr("s"*32), organizations=frozenset({"acme"}))


def ecs_document() -> dict[str, Any]:
    return {"format": "ecs-auth-v1", "source": "authorized-export", "assets": {"host-1": str(uuid4())},
            "events": [{"@timestamp": NOW.isoformat(), "host": {"id": "host-1"},
                        "event": {"id": "stable-id", "category": ["authentication"], "outcome": "failure"},
                        "message": "PRIVATE-PASSWORD-RAW-LOG", "user": {"name": "PRIVATE-PERSON"}}]}


def test_ecs_normalization_is_stable_explicitly_mapped_and_drops_raw_fields() -> None:
    document = ecs_document()
    first = normalize_ecs(json.dumps(document).encode())
    assert first == normalize_ecs(json.dumps(document, indent=2).encode())
    assert first.events[0].asset_id == next(iter(document["assets"].values())) or str(first.events[0].asset_id) == next(iter(document["assets"].values()))
    assert first.events[0].outcome.value == "failure" and "PRIVATE" not in first.model_dump_json()


@pytest.mark.parametrize("fault", ["host", "category", "timestamp", "outcome", "ambiguous", "duplicate-id", "alert-kind"])
def test_ecs_rejects_missing_or_ambiguous_provenance(fault: str) -> None:
    document = ecs_document()
    row = document["events"][0]
    if fault == "host": row["host"]["id"] = "unknown-host"
    elif fault == "category": row["event"]["category"] = ["process"]
    elif fault == "timestamp": row["@timestamp"] = "2026-12-07T12:00:00"
    elif fault == "outcome": row["event"]["outcome"] = "probably-compromised"
    elif fault == "ambiguous": row["host.id"] = "other-host"
    elif fault == "duplicate-id": document["events"].append(row)
    else: row["event"]["kind"] = "alert"
    with pytest.raises(EcsImportError):
        normalize_ecs(json.dumps(document).encode())
