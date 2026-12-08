"""Authenticated tenant administration; invitation tokens are never listed or audited."""
from __future__ import annotations

from collections.abc import Awaitable, Callable
from uuid import UUID

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from art_sim.api.operations import Error, Record, Require, Throttle
from art_sim.control_plane import (
    ControlPlaneCapacity,
    ControlPlaneConflict,
    ControlPlaneMissing,
    ControlPlaneService,
    ControlPlaneStoreError,
    InvitationAccept,
    InvitationCreate,
    MemberChange,
    ProfileChange,
    TeamCreate,
    VersionChange,
)
from art_sim.security.audit import SecurityEventType
from art_sim.security.identity import Principal
from art_sim.security.permissions import Permission
from art_sim.security.rate_limit import RateLimitPolicy


def install_control_plane_routes(
    app: FastAPI, service: ControlPlaneService | None, *, require: Require,
    principal: Callable[..., Awaitable[Principal]], throttle: Throttle, record: Record,
    error: Error, audit_ready: Callable[[], Awaitable[None]], committed: Record,
    mfa_required: bool = False,
) -> None:
    def configured() -> ControlPlaneService:
        if service is None:
            raise HTTPException(409, "Administration is not configured")
        return service

    @app.exception_handler(ControlPlaneConflict)
    async def conflict(request: Request, _: ControlPlaneConflict) -> JSONResponse:
        return error(request, 409, "ADMINISTRATION_CONFLICT", "Administration changed or the invitation is no longer valid; reload before retrying")

    @app.exception_handler(ControlPlaneMissing)
    async def missing(request: Request, _: ControlPlaneMissing) -> JSONResponse:
        return error(request, 404, "ADMINISTRATION_NOT_FOUND", "Administration record is unavailable")

    @app.exception_handler(ControlPlaneCapacity)
    async def capacity(request: Request, _: ControlPlaneCapacity) -> JSONResponse:
        return error(request, 409, "ADMINISTRATION_CAPACITY", "Administration capacity was reached")

    @app.exception_handler(ControlPlaneStoreError)
    async def unavailable(request: Request, _: ControlPlaneStoreError) -> JSONResponse:
        return error(request, 503, "ADMINISTRATION_UNAVAILABLE", "Administration storage is temporarily unavailable")

    async def write(request: Request, identity: Principal) -> None:
        await throttle(request, f"{identity.organization_id}:{identity.subject}", RateLimitPolicy("admin", 30))
        if mfa_required and not identity.authentication.mfa_satisfied:
            raise HTTPException(403, "MFA_REQUIRED")
        await audit_ready()

    async def done(request: Request, identity: Principal) -> None:
        await committed(request, SecurityEventType.ORGANIZATION_CHANGED, "succeeded", identity)

    async def read(request: Request, identity: Principal) -> None:
        await throttle(request, identity.organization_id, RateLimitPolicy("administration_read", 120))
        await record(request, SecurityEventType.ADMIN_READ, "succeeded", identity)

    @app.get("/api/v1/administration/organization")
    async def profile(request: Request, identity: Principal = Depends(require(Permission.ORGANIZATION_MANAGE))) -> dict[str, object]:  # noqa: B008
        await read(request, identity)
        return await configured().profile(identity.organization_id)

    @app.put("/api/v1/administration/organization")
    async def change_profile(request: Request, body: ProfileChange, identity: Principal = Depends(require(Permission.ORGANIZATION_MANAGE))) -> dict[str, object]:  # noqa: B008
        await write(request, identity)
        result = await configured().change_profile(identity, body)
        await done(request, identity)
        return result

    @app.get("/api/v1/administration/teams")
    async def teams(request: Request, identity: Principal = Depends(require(Permission.ORGANIZATION_MANAGE))) -> dict[str, object]:  # noqa: B008
        await read(request, identity)
        return await configured().teams(identity.organization_id)

    @app.post("/api/v1/administration/teams", status_code=201)
    async def team(request: Request, body: TeamCreate, identity: Principal = Depends(require(Permission.ORGANIZATION_MANAGE))) -> dict[str, object]:  # noqa: B008
        await write(request, identity)
        result = await configured().create_team(identity.organization_id, body)
        await done(request, identity)
        return result

    @app.get("/api/v1/administration/invitations")
    async def invitations(request: Request, identity: Principal = Depends(require(Permission.ORGANIZATION_MANAGE))) -> dict[str, object]:  # noqa: B008
        await read(request, identity)
        return await configured().invitations(identity.organization_id)

    @app.post("/api/v1/administration/invitations", status_code=201)
    async def invitation(request: Request, body: InvitationCreate, identity: Principal = Depends(require(Permission.ORGANIZATION_MANAGE))) -> dict[str, object]:  # noqa: B008
        await write(request, identity)
        result = await configured().invite(identity.organization_id, body)
        await done(request, identity)
        return result

    @app.post("/api/v1/administration/invitations/{invitation_id}/revoke")
    async def revoke(request: Request, invitation_id: UUID, body: VersionChange, identity: Principal = Depends(require(Permission.ORGANIZATION_MANAGE))) -> dict[str, object]:  # noqa: B008
        await write(request, identity)
        result = await configured().revoke(identity.organization_id, invitation_id, body)
        await done(request, identity)
        return result

    @app.post("/api/v1/administration/invitations/accept")
    async def accept(request: Request, body: InvitationAccept, identity: Principal = Depends(principal)) -> dict[str, object]:  # noqa: B008
        await write(request, identity)
        result = await configured().accept(identity, body)
        await done(request, identity)
        return result

    @app.get("/api/v1/administration/members")
    async def members(request: Request, identity: Principal = Depends(require(Permission.ORGANIZATION_MANAGE))) -> dict[str, object]:  # noqa: B008
        await read(request, identity)
        return await configured().members(identity.organization_id)

    @app.patch("/api/v1/administration/members/{member_id}")
    async def member(request: Request, member_id: UUID, body: MemberChange, identity: Principal = Depends(require(Permission.ORGANIZATION_MANAGE))) -> dict[str, object]:  # noqa: B008
        await write(request, identity)
        result = await configured().change_member(identity.organization_id, member_id, body)
        await done(request, identity)
        return result
