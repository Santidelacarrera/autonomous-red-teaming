"""Explicit tenant-scoped automation actions under the existing OIDC/audit boundary."""
from __future__ import annotations

from collections.abc import Awaitable, Callable
from uuid import UUID

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from art_sim.api.operations import Error, Record, Require, Throttle
from art_sim.automation import AutomationConflict, AutomationService, AutomationStoreError
from art_sim.automation.models import NotificationCreate, ScheduleCreate, ScheduleUpdate
from art_sim.security.audit import SecurityEventType
from art_sim.security.identity import Principal
from art_sim.security.permissions import Permission
from art_sim.security.rate_limit import RateLimitPolicy


def install_automation_routes(
    app: FastAPI, service: AutomationService | None, *, require: Require, throttle: Throttle,
    record: Record, error: Error, audit_ready: Callable[[], Awaitable[None]], committed: Record,
    mfa_required: bool = False,
) -> None:
    def configured() -> AutomationService:
        if service is None:
            raise HTTPException(409, "Automation is not configured")
        return service

    async def write(request: Request, identity: Principal) -> None:
        if mfa_required and not identity.authentication.mfa_satisfied:
            await record(request, SecurityEventType.MFA_FAILURE, "denied", identity)
            raise HTTPException(403, "MFA_REQUIRED")
        await throttle(request, f"{identity.organization_id}:{identity.subject}", RateLimitPolicy("admin", 30))
        await audit_ready()

    @app.exception_handler(AutomationConflict)
    async def conflict(request: Request, _: AutomationConflict) -> JSONResponse:
        return error(request, 409, "AUTOMATION_CONFLICT", "Automation state conflicts; reload before retrying")

    @app.exception_handler(AutomationStoreError)
    async def unavailable(request: Request, _: AutomationStoreError) -> JSONResponse:
        return error(request, 503, "AUTOMATION_UNAVAILABLE", "Automation storage is unavailable")

    @app.get("/api/v1/automation/schedules", tags=["automation"])
    async def schedules(identity: Principal = Depends(require(Permission.SIMULATION_READ))) -> dict[str, object]:  # noqa: B008
        current = configured()
        return {"items": [x.model_dump(mode="json") for x in await current.schedules(identity.organization_id)],
                "durable": current.durable, "scenarios": sorted(current.scenarios), "limit": 100}

    @app.post("/api/v1/automation/schedules", tags=["automation"], status_code=201)
    async def create(request: Request, body: ScheduleCreate,
                     identity: Principal = Depends(require(Permission.SIMULATION_CREATE))) -> dict[str, object]:  # noqa: B008
        current = configured()
        await write(request, identity)
        try:
            result = await current.create_schedule(identity.organization_id, body)
        except ValueError:
            raise HTTPException(422, "Scenario is not available for scheduling") from None
        await committed(request, SecurityEventType.AUTOMATION_CHANGED, "succeeded", identity)
        return result.model_dump(mode="json")

    @app.patch("/api/v1/automation/schedules/{job_id}", tags=["automation"])
    async def update(request: Request, job_id: UUID, body: ScheduleUpdate,
                     identity: Principal = Depends(require(Permission.SIMULATION_CREATE))) -> dict[str, object]:  # noqa: B008
        current = configured()
        await write(request, identity)
        result = await current.update_schedule(identity.organization_id, job_id, body)
        await committed(request, SecurityEventType.AUTOMATION_CHANGED, "succeeded", identity)
        return result.model_dump(mode="json")

    @app.post("/api/v1/automation/run-due", tags=["automation"])
    async def run_due(request: Request,
                      identity: Principal = Depends(require(Permission.SIMULATION_CREATE))) -> dict[str, int]:  # noqa: B008
        current = configured()
        await write(request, identity)
        result = await current.tick(identity.organization_id)
        await committed(request, SecurityEventType.AUTOMATION_CHANGED, "succeeded", identity)
        return result

    @app.get("/api/v1/automation/destinations", tags=["automation"])
    async def destinations(identity: Principal = Depends(require(Permission.SECURITY_ADMIN))) -> dict[str, object]:  # noqa: B008
        return {"items": configured().destinations_public(identity.organization_id)}

    @app.get("/api/v1/automation/deliveries", tags=["automation"])
    async def deliveries(identity: Principal = Depends(require(Permission.SECURITY_ADMIN))) -> dict[str, object]:  # noqa: B008
        current = configured()
        return {"items": [x.model_dump(mode="json") for x in await current.deliveries(identity.organization_id)],
                "durable": current.durable, "limit": 100}

    @app.post("/api/v1/automation/notifications", tags=["automation"], status_code=202)
    async def enqueue(request: Request, body: NotificationCreate,
                      identity: Principal = Depends(require(Permission.SECURITY_ADMIN))) -> dict[str, object]:  # noqa: B008
        current = configured()
        await write(request, identity)
        try:
            result = await current.enqueue(identity.organization_id, body)
        except ValueError:
            raise HTTPException(422, "Notification destination is unavailable") from None
        await committed(request, SecurityEventType.NOTIFICATION_QUEUED, "succeeded", identity)
        return result.model_dump(mode="json")

    @app.post("/api/v1/automation/deliver", tags=["automation"])
    async def deliver(request: Request,
                      identity: Principal = Depends(require(Permission.SECURITY_ADMIN))) -> dict[str, int]:  # noqa: B008
        current = configured()
        await write(request, identity)
        result = await current.deliver(identity.organization_id)
        await committed(request, SecurityEventType.NOTIFICATION_QUEUED, "succeeded", identity)
        return result
