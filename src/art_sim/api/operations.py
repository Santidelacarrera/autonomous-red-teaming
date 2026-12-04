"""Tenant-mediated security operations routes using the existing identity/audit boundary."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from hashlib import sha256
from typing import Any, TypeVar
from uuid import UUID

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse

from art_sim.detection import (
    AssetEvidenceReferenceError,
    DetectionConflictError,
    DetectionLimitError,
    DetectionService,
    DetectionStoreError,
    DetectionValidationError,
    EventBatch,
    IncidentNotFoundError,
    IncidentStateError,
    IncidentStatus,
    IncidentUpdate,
)
from art_sim.inventory.service import InventoryService
from art_sim.inventory.workload import AnalysisBusyError, AnalysisWorkload
from art_sim.playbooks.service import CATALOG, PlaybookRequest, PlaybookService
from art_sim.security.audit import SecurityEventType
from art_sim.security.identity import Principal
from art_sim.security.permissions import Permission
from art_sim.security.rate_limit import RateLimitPolicy

T = TypeVar("T")
Require = Callable[[Permission], Callable[..., Awaitable[Principal]]]
Throttle = Callable[[Request, str, RateLimitPolicy], Awaitable[None]]
Record = Callable[[Request, SecurityEventType, str, Principal], Awaitable[None]]
Error = Callable[[Request, int, str, str], JSONResponse]


class OperationsNotConfigured(Exception):
    pass


def install_operations_routes(
    app: FastAPI, service: DetectionService | None, inventory: InventoryService | None,
    *, require: Require, throttle: Throttle, record: Record, error: Error, mfa_required: bool = False,
    audit_ready: Callable[[], Awaitable[None]], committed: Record,
) -> None:
    workload = AnalysisWorkload(capacity=4)
    playbooks = PlaybookService(service, inventory) if service is not None and inventory is not None else None

    def configured() -> DetectionService:
        if service is None:
            raise OperationsNotConfigured
        return service

    async def bounded(identity: Principal, work: Callable[[], Awaitable[T]]) -> T:
        try:
            return await workload.run_async(identity.organization_id, work, 25)
        except TimeoutError:
            raise AnalysisBusyError("Security operation exceeded its time budget") from None

    @app.exception_handler(OperationsNotConfigured)
    async def unconfigured(request: Request, _: OperationsNotConfigured) -> JSONResponse:
        return error(request, 409, "OPERATIONS_NOT_CONFIGURED", "Security operations is not configured on this deployment")

    @app.exception_handler(DetectionValidationError)
    async def invalid(request: Request, _: DetectionValidationError) -> JSONResponse:
        return error(request, 422, "INVALID_OBSERVATION", "Observation time, asset or finding evidence is invalid for this organization")

    @app.exception_handler(IncidentNotFoundError)
    async def missing(request: Request, _: IncidentNotFoundError) -> JSONResponse:
        return error(request, 404, "INCIDENT_NOT_FOUND", "Incident is unavailable")

    @app.exception_handler(IncidentStateError)
    async def state_conflict(request: Request, _: IncidentStateError) -> JSONResponse:
        return error(request, 409, "INCIDENT_STATE_CONFLICT", "Incident transition requires valid state and matching post-change evidence")

    @app.exception_handler(DetectionConflictError)
    async def version_conflict(request: Request, _: DetectionConflictError) -> JSONResponse:
        return error(request, 409, "EVIDENCE_CONFLICT", "An evidence ID or incident version conflicts with retained state; reload before retrying")

    @app.exception_handler(DetectionLimitError)
    async def capacity(request: Request, _: DetectionLimitError) -> JSONResponse:
        return error(request, 409, "EVIDENCE_CAPACITY", "Security evidence capacity or export budget was reached; no retained evidence was discarded")

    @app.exception_handler(DetectionStoreError)
    async def unavailable(request: Request, _: DetectionStoreError) -> JSONResponse:
        return error(request, 503, "DETECTION_STORE_UNAVAILABLE", "Security evidence storage is temporarily unavailable")

    @app.exception_handler(AssetEvidenceReferenceError)
    async def asset_referenced(request: Request, _: AssetEvidenceReferenceError) -> JSONResponse:
        return error(request, 409, "ASSET_REFERENCED", "Asset is referenced by retained security evidence and cannot be removed")

    @app.get("/api/v1/operations/summary", tags=["operations"])
    async def summary(identity: Principal = Depends(require(Permission.INCIDENT_READ))) -> dict[str, object]:  # noqa: B008
        async def read() -> dict[str, object]:
            result = await configured().summary(identity.organization_id)
            if inventory is not None:
                result["inventory"] = await inventory.summary(identity.organization_id)
            return result
        return await bounded(identity, read)

    @app.post("/api/v1/telemetry/events", tags=["operations"], status_code=202)
    async def ingest(
        request: Request, batch: EventBatch,
        identity: Principal = Depends(require(Permission.TELEMETRY_INGEST)),  # noqa: B008
    ) -> dict[str, object]:
        await throttle(request, identity.organization_id, RateLimitPolicy("telemetry_ingest", 30))
        await audit_ready()
        collector = sha256(f"{identity.issuer}\x00{identity.subject}".encode()).hexdigest()
        result = await bounded(identity, lambda: configured().ingest(identity.organization_id, batch, collector))
        await committed(request, SecurityEventType.TELEMETRY_INGESTED, "succeeded", identity)
        return result.model_dump(mode="json")

    @app.get("/api/v1/telemetry/identity", tags=["operations"])
    async def collector_identity(
        identity: Principal = Depends(require(Permission.TELEMETRY_INGEST)),  # noqa: B008
    ) -> dict[str, str]:
        """Expose only the verified caller's own intake identity for resumable collectors."""
        return {"organization_id": identity.organization_id,
                "collector_id": sha256(f"{identity.issuer}\x00{identity.subject}".encode()).hexdigest()}

    @app.get("/api/v1/telemetry/events", tags=["operations"])
    async def events(
        limit: int = Query(default=50, ge=1, le=200), offset: int = Query(default=0, ge=0, le=1_000_000),
        identity: Principal = Depends(require(Permission.TELEMETRY_READ)),  # noqa: B008
    ) -> dict[str, object]:
        rows, total = await bounded(identity, lambda: configured().list_events(identity.organization_id, limit, offset))
        return {"items": [row.model_dump(mode="json") for row in rows], "total": total, "limit": limit, "offset": offset}

    @app.get("/api/v1/detections", tags=["operations"])
    async def detections(
        limit: int = Query(default=50, ge=1, le=200), offset: int = Query(default=0, ge=0, le=1_000_000),
        identity: Principal = Depends(require(Permission.INCIDENT_READ)),  # noqa: B008
    ) -> dict[str, object]:
        rows, total = await bounded(identity, lambda: configured().list_detections(identity.organization_id, limit, offset))
        return {"items": [row.model_dump(mode="json") for row in rows], "total": total, "limit": limit, "offset": offset}

    @app.get("/api/v1/incidents", tags=["operations"])
    async def incidents(
        status: IncidentStatus | None = None, limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0, le=1_000_000),
        identity: Principal = Depends(require(Permission.INCIDENT_READ)),  # noqa: B008
    ) -> dict[str, object]:
        rows, total = await bounded(identity, lambda: configured().list_incidents(identity.organization_id, limit, offset, status))
        return {"items": [row.model_dump(mode="json") for row in rows], "total": total, "limit": limit, "offset": offset}

    @app.get("/api/v1/incidents/{incident_id}", tags=["operations"])
    async def incident(incident_id: UUID, identity: Principal = Depends(require(Permission.INCIDENT_READ))) -> dict[str, object]:  # noqa: B008
        result = await bounded(identity, lambda: configured().get_incident(identity.organization_id, incident_id))
        return result.model_dump(mode="json")

    @app.get("/api/v1/incidents/{incident_id}/evidence", tags=["operations"])
    async def evidence(incident_id: UUID, identity: Principal = Depends(require(Permission.INCIDENT_READ))) -> dict[str, object]:  # noqa: B008
        async def read() -> dict[str, object]:
            rows, matches = await configured().evidence(identity.organization_id, incident_id)
            candidates = await configured().verification_candidates(identity.organization_id, incident_id)
            return {"events": [row.model_dump(mode="json") for row in rows],
                    "detections": [row.model_dump(mode="json") for row in matches],
                    "verification_candidates": [row.model_dump(mode="json") for row in candidates]}
        return await bounded(identity, read)

    @app.post("/api/v1/incidents/{incident_id}/update", tags=["operations"])
    async def update(
        request: Request, incident_id: UUID, change: IncidentUpdate,
        identity: Principal = Depends(require(Permission.INCIDENT_MANAGE)),  # noqa: B008
    ) -> dict[str, object]:
        await throttle(request, identity.organization_id, RateLimitPolicy("incident_manage", 30))
        if mfa_required and change.status in (IncidentStatus.RESOLVED, IncidentStatus.CLOSED) and not identity.authentication.mfa_satisfied:
            await record(request, SecurityEventType.MFA_FAILURE, "denied", identity)
            raise HTTPException(status_code=403, detail="MFA_REQUIRED")
        await audit_ready()
        updated = await bounded(identity, lambda: configured().update_incident(identity.organization_id, incident_id, change, identity.subject))
        await committed(request, SecurityEventType.INCIDENT_CHANGED, "succeeded", identity)
        return updated.model_dump(mode="json")

    @app.get("/api/v1/incidents/{incident_id}/export", tags=["operations"])
    async def export_incident(
        request: Request, incident_id: UUID,
        identity: Principal = Depends(require(Permission.INCIDENT_READ)),  # noqa: B008
    ) -> JSONResponse:
        await throttle(request, identity.organization_id, RateLimitPolicy("evidence_export", 5))
        result = await bounded(identity, lambda: configured().export_incident(identity.organization_id, incident_id))
        # An export is read-only: fail before releasing data if audit append fails.
        await record(request, SecurityEventType.SECURITY_EVIDENCE_EXPORTED, "succeeded", identity)
        return JSONResponse(result, headers={"Content-Disposition": f'attachment; filename="incident-{incident_id}.json"', "Cache-Control": "no-store"})

    @app.get("/api/v1/playbooks", tags=["playbooks"])
    async def catalog(identity: Principal = Depends(require(Permission.PLAYBOOK_READ))) -> dict[str, object]:  # noqa: B008
        configured()
        return {"items": list(CATALOG), "execution_mode": "deterministic; recommendations only"}

    @app.post("/api/v1/incidents/{incident_id}/playbooks", tags=["playbooks"])
    async def run_playbook(
        request: Request, incident_id: UUID, payload: PlaybookRequest,
        identity: Principal = Depends(require(Permission.PLAYBOOK_RUN)),  # noqa: B008
    ) -> dict[str, Any]:
        if playbooks is None:
            raise OperationsNotConfigured
        await throttle(request, identity.organization_id, RateLimitPolicy("investigation", 10))
        await audit_ready()
        updated = await playbooks.run(identity.organization_id, incident_id, payload, identity.subject)
        await committed(request, SecurityEventType.PLAYBOOK_COMPLETED, "succeeded", identity)
        return updated.model_dump(mode="json")

    @app.get("/api/v1/operations/report", tags=["operations"])
    async def report(identity: Principal = Depends(require(Permission.INCIDENT_READ))) -> dict[str, object]:  # noqa: B008
        async def read() -> dict[str, object]:
            rows, total = await configured().list_incidents(identity.organization_id, 200, 0)
            return {"generated_at": datetime.now(UTC).isoformat(), "organization_id": identity.organization_id,
                    "summary": await configured().summary(identity.organization_id),
                    "incidents": [row.model_dump(mode="json") for row in rows], "truncated": total > len(rows),
                    "qualification": "Source-attested observations and deterministic detections; no proof of compromise or independently verified production remediation."}
        return await bounded(identity, read)
