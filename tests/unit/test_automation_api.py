"""Automation routes mediate tenant, permissions, MFA and audit before writes."""
from __future__ import annotations

from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import SecretStr

from art_sim.api.automation import install_automation_routes
from art_sim.automation import AutomationService, InMemoryAutomationStore
from art_sim.automation.models import Destination
from art_sim.security.audit import SecurityEventType
from art_sim.security.identity import (
    ApiRole,
    AuthenticationContext,
    AuthenticationMethod,
    Principal,
)
from art_sim.security.permissions import Permission, permissions_for_roles
from art_sim.security.rate_limit import RateLimitPolicy


def app_fixture() -> tuple[FastAPI, InMemoryAutomationStore, list[str]]:
    app, store, audit = FastAPI(), InMemoryAutomationStore(), []

    async def dispatch(org: str, scenario: str, key: str) -> object:
        return {"run_id": str(uuid4())}

    service = AutomationService(store, dispatch, destinations=(Destination(destination_id="ops", url=SecretStr("https://notify.example.invalid"),
        signing_secret=SecretStr("s"*32), organizations=frozenset({"acme"})),))

    def require(permission: Permission) -> Callable[..., Awaitable[Principal]]:
        async def identity(request: Request) -> Principal:
            token = request.headers.get("Authorization")
            if token not in {"Bearer viewer", "Bearer admin", "Bearer no-mfa", "Bearer foreign"}:
                raise HTTPException(401)
            roles = frozenset({ApiRole.VIEWER if token == "Bearer viewer" else ApiRole.ADMIN})
            result = Principal(subject="fixture", issuer="https://idp.invalid", organization_id="foreign" if token == "Bearer foreign" else "acme",
                roles=roles, permissions=permissions_for_roles(roles),
                authentication=AuthenticationContext(method=AuthenticationMethod.OIDC, mfa_satisfied=token != "Bearer no-mfa"))
            if permission.value not in result.permissions:
                raise HTTPException(403)
            return result
        return identity

    async def throttle(request: Request, key: str, policy: RateLimitPolicy) -> None:
        audit.append("throttle")

    async def record(request: Request, event: SecurityEventType, outcome: str, identity: Principal) -> None:
        audit.append(event.value)

    async def ready() -> None:
        audit.append("ready")

    def error(request: Request, status: int, code: str, message: str) -> JSONResponse:
        return JSONResponse({"error": {"code": code, "message": message}}, status_code=status)

    install_automation_routes(app, service, require=require, throttle=throttle, record=record, error=error,
                              audit_ready=ready, committed=record, mfa_required=True)
    return app, store, audit


def body() -> dict[str, Any]:
    return {"scenario_id": "shadow-demo", "interval_minutes": 5, "next_due": datetime.now(UTC).isoformat()}


async def test_viewer_and_non_mfa_admin_cannot_change_schedules() -> None:
    app, store, audit = app_fixture()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://test") as client:
        assert (await client.post("/api/v1/automation/schedules", json=body())).status_code == 401
        assert (await client.post("/api/v1/automation/schedules", json=body(), headers={"Authorization": "Bearer viewer"})).status_code == 403
        response = await client.post("/api/v1/automation/schedules", json=body(), headers={"Authorization": "Bearer no-mfa"})
        assert response.status_code == 403 and response.json()["detail"] == "MFA_REQUIRED"
    assert store.jobs == {} and audit == ["authentication.mfa_failure"]


async def test_schedule_lifecycle_is_tenant_bound_and_audited() -> None:
    app, store, audit = app_fixture()
    headers = {"Authorization": "Bearer admin"}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://test") as client:
        response = await client.post("/api/v1/automation/schedules", json=body(), headers=headers)
        assert response.status_code == 201
        job = response.json()
        assert audit[:3] == ["throttle", "ready", "automation.changed"]
        rows = (await client.get("/api/v1/automation/schedules", headers=headers)).json()
        assert rows["items"][0]["job_id"] == job["job_id"]
        other = (await client.get("/api/v1/automation/schedules", headers={"Authorization": "Bearer foreign"})).json()
        assert other["items"] == []
        patch = {"expected_version": 1, "enabled": False}
        assert (await client.patch("/api/v1/automation/schedules/" + job["job_id"], json=patch, headers={"Authorization": "Bearer foreign"})).status_code == 409
        assert (await client.patch("/api/v1/automation/schedules/" + job["job_id"], json=patch, headers=headers)).status_code == 200
        assert (await client.patch("/api/v1/automation/schedules/" + job["job_id"], json=patch, headers=headers)).status_code == 409
        assert (await client.post("/api/v1/automation/run-due", headers=headers)).json()["claimed"] == 0
    assert len(store.jobs) == 1


async def test_notification_request_cannot_choose_urls_or_another_tenant_destination() -> None:
    app, store, audit = app_fixture()
    body = {"destination_id": "ops", "kind": "test", "reference_id": str(uuid4()), "status": "test", "event_id": str(uuid4())}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://test") as client:
        headers = {"Authorization": "Bearer admin"}
        assert (await client.post("/api/v1/automation/notifications", json=body | {"url": "https://attacker.invalid"}, headers=headers)).status_code == 422
        assert (await client.post("/api/v1/automation/notifications", json=body, headers={"Authorization": "Bearer foreign"})).status_code == 422
        assert (await client.post("/api/v1/automation/notifications", json=body, headers=headers)).status_code == 202
        assert (await client.post("/api/v1/automation/notifications", json=body, headers=headers)).status_code == 202
        assert "notification.queued" in audit
        rows = (await client.get("/api/v1/automation/deliveries", headers=headers)).json()["items"]
        assert len(rows) == 1
    assert len(store.jobs) == 1
