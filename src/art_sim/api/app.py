"""FastAPI composition root with versioned, authenticated, proposal-only endpoints."""

from __future__ import annotations

import asyncio
import logging
import re
from collections import OrderedDict
from collections.abc import Awaitable, Callable
from contextlib import AbstractAsyncContextManager
from hashlib import sha256
from time import monotonic, perf_counter
from typing import Any, NoReturn, TypeVar, cast
from uuid import UUID, uuid4

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator
from starlette.middleware.base import RequestResponseEndpoint
from starlette.middleware.cors import CORSMiddleware
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from art_sim.api.automation import install_automation_routes
from art_sim.api.billing_live import install_billing_routes
from art_sim.api.control_plane import install_control_plane_routes
from art_sim.api.operations import install_operations_routes
from art_sim.api.security import Authenticator, Principal
from art_sim.api.services import (
    Admit,
    ApprovalService,
    CancellationService,
    ComplianceService,
    ExposureService,
    SimulationResultService,
    SimulationReviewService,
    SimulationService,
)
from art_sim.automation.service import AutomationService
from art_sim.billing import EntitlementService, FeatureNotInPlanError, Metric, QuotaExceededError
from art_sim.billing.economics import UnitEconomicsScenario, unit_economics
from art_sim.billing.reconciliation import BillingService
from art_sim.control_plane import ControlPlaneService
from art_sim.detection import DetectionService
from art_sim.domain.exceptions import (
    ApprovalExpiredError,
    ApprovalRequiredError,
    AuthenticationError,
    AuthorizationError,
    ConfigurationError,
    ExternalDependencyError,
    ResultNotAvailableError,
)
from art_sim.intel.attack_catalog import FileAttackSource
from art_sim.inventory import (
    InventoryBundle,
    InventoryIntegrityError,
    InventoryLimitError,
    InventoryService,
)
from art_sim.inventory.workload import AnalysisBusyError
from art_sim.mesh.adapter import AdapterError
from art_sim.mesh.audit import AuditUnavailable
from art_sim.mesh.models import IncidentState
from art_sim.mesh.orchestrator import Incident, InvalidIncidentState, ScopeError
from art_sim.mesh.report import render_pdf as render_mesh_pdf
from art_sim.mesh.service import (
    ApproverRejected,
    AuditReport,
    IncidentNotFound,
    MeshNotConfigured,
    MeshService,
)
from art_sim.mesh.store import MeshStoreError
from art_sim.observability.telemetry import MetricsRegistry
from art_sim.platform.config import RuntimeEnvironment
from art_sim.platform.health import HealthService, HealthStatus
from art_sim.platform.models import SimulationRun, SimulationRunStatus
from art_sim.platform.sqlite import CrossOrganizationAccessError, OperationalStoreError
from art_sim.remediation.models import ApprovalDecision, PreApprovalStatus
from art_sim.security.audit import (
    AuditDurability,
    NullSecurityAuditSink,
    SecurityAuditEvent,
    SecurityAuditSink,
    SecurityEventType,
)
from art_sim.security.client_ip import client_address
from art_sim.security.config import SecuritySettings
from art_sim.security.permissions import Permission, authorize
from art_sim.security.rate_limit import (
    PeekableRateLimiter,
    RateLimiter,
    RateLimiterScope,
    RateLimitPolicy,
    UnlimitedRateLimiter,
)
from art_sim.security.revocation import RevocationScope, TokenRevocationStore
from art_sim.security.sessions import SessionLifecycle, StatelessBearerSession
from art_sim.worker.models import SimulationArtifacts
from art_sim.worker.retry import TransientAdapterError


class CreateSimulationRequest(BaseModel):
    """Controlled scenario selection; arbitrary attack definitions are not accepted."""

    model_config = ConfigDict(extra="forbid")

    scenario_id: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,127}$")


class BatchCreateSimulationRequest(BaseModel):
    """Bounded repetition of one allow-listed Shadow scenario."""

    model_config = ConfigDict(extra="forbid")

    scenario_ids: tuple[str, ...] = Field(min_length=1, max_length=10)
    count: int = Field(ge=1, le=10)


_CONTROL_CHARACTERS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")  # C0 except \t \n \r, and DEL


class ApprovalRequest(BaseModel):
    """One human decision; backend CAS controls all state transitions."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)  # the store strips too: pad-only reasons are a 422

    decision: ApprovalDecision
    reason: str = Field(min_length=10, max_length=512)

    @field_validator("reason")
    @classmethod
    def _no_control_characters(cls, value: str) -> str:
        # PostgreSQL jsonb rejects \u0000 (a false 503 downstream); other C0/DEL characters have no place in a log line.
        if _CONTROL_CHARACTERS.search(value):
            raise ValueError("reason must not contain control characters")
        return value


class ApiError(BaseModel):
    """Stable safe error envelope shared by expected failures."""

    code: str
    message: str
    request_id: str


T = TypeVar("T")

MAX_REQUEST_BODY_BYTES = 65_536
_REQUEST_ID = re.compile(r"[A-Za-z0-9-]{1,64}")  # ASCII only: str.isalnum() accepts non-ASCII letters


class _BodyLimitMiddleware:
    """Count body bytes as they stream in, so chunked / HTTP/2 bodies without Content-Length are bounded too.

    The overflow is raised from ``receive`` as an HTTP 413, answered by the standard error envelope.
    """

    def __init__(self, app: ASGIApp, limit: int = MAX_REQUEST_BODY_BYTES) -> None:
        self._app = app
        self._limit = limit

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return
        seen = 0

        async def counted() -> Message:
            nonlocal seen
            message = await receive()
            if message["type"] == "http.request":
                seen += len(message.get("body", b""))
                if seen > self._limit:
                    raise HTTPException(status_code=413)
            return message

        await self._app(scope, counted, send)


def _run_response(run: SimulationRun) -> dict[str, object]:
    """Serialize only the public, secret-free SimulationRun contract."""
    return run.model_dump(mode="json")


class MeshScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset_id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/@-]*$")


class MeshApproveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    artifact_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


_LOGGER = logging.getLogger(__name__)
_MFA_REQUIRED = "MFA_REQUIRED"  # HTTPException.detail marker mapped to the MFA_REQUIRED error code
_READINESS_CACHE_SECONDS = 5.0
_MAX_AUDITED_DENIALS = 10_000
_MAX_AUDITED_SUCCESSES = 10_000
_SUCCESS_AUDIT_WINDOW_SECONDS = 3600.0
# 409 detail markers mapped by http_error to specific error codes (code -> public message).
_CONFLICT_CODES = {
    "APPROVAL_STATE_CONFLICT": "Approval state conflicts with this request",
    "APPROVAL_BLOCKED": "Automated pre-approval blocked this countermeasure",
    "CANCELLATION_NOT_CONFIGURED": "Cancellation is not configured",
}


def create_app(
    simulation_service: SimulationService,
    approval_service: ApprovalService,
    health_service: HealthService,
    authenticator: Authenticator,
    lifespan: Callable[[FastAPI], AbstractAsyncContextManager[None]] | None = None,
    *,
    security_settings: SecuritySettings | None = None,
    rate_limiter: RateLimiter | None = None,
    security_audit: SecurityAuditSink | None = None,
    security_metrics: MetricsRegistry | None = None,
    session_lifecycle: SessionLifecycle | None = None,
    result_service: SimulationResultService | None = None,
    review_service: SimulationReviewService | None = None,
    cancellation_service: CancellationService | None = None,
    exposure_service: ExposureService | None = None,
    entitlements: EntitlementService | None = None,
    compliance_service: ComplianceService | None = None,
    token_revocations: TokenRevocationStore | None = None,
    inventory_service: InventoryService | None = None,
    mesh_service: MeshService | None = None,
    attack_source: FileAttackSource | None = None,
    max_request_bytes: int = MAX_REQUEST_BODY_BYTES,
    detection_service: DetectionService | None = None,
    control_plane: ControlPlaneService | None = None,
    billing_service: BillingService | None = None,
    automation_service: AutomationService | None = None,
) -> FastAPI:
    """Compose the HTTP layer entirely from injected application services."""
    security = security_settings or SecuritySettings()
    if getattr(authenticator, "provider_kind", None) != security.authentication_provider.value:
        raise ConfigurationError("Configured authentication provider does not match its adapter")
    if security.environment is RuntimeEnvironment.PRODUCTION:
        if control_plane is not None and not control_plane.durable:
            raise ConfigurationError("Production requires durable administration storage")
        if billing_service is not None and not billing_service.durable:
            raise ConfigurationError("Production requires durable billing reconciliation")
        if automation_service is not None and not automation_service.durable:
            raise ConfigurationError("Production requires durable automation storage")
        if detection_service is not None and not detection_service.durable:
            raise ConfigurationError("Production requires durable security evidence storage")
        if (
            rate_limiter is None
            or getattr(rate_limiter, "deployment_scope", None) is not RateLimiterScope.DISTRIBUTED
        ):
            raise ConfigurationError("Production requires a shared rate limiter")
        if (
            security_audit is None
            or getattr(security_audit, "durability", None) is not AuditDurability.DURABLE
        ):
            raise ConfigurationError("Production requires a durable security audit sink")
        if (
            token_revocations is None
            or getattr(token_revocations, "scope", None) is not RevocationScope.DISTRIBUTED
        ):
            raise ConfigurationError("Production requires a shared token revocation store")
    limiter = rate_limiter or UnlimitedRateLimiter()
    audit = security_audit or NullSecurityAuditSink()
    metrics = security_metrics or MetricsRegistry()
    sessions = session_lifecycle or StatelessBearerSession()
    app = FastAPI(title="Autonomous Red Teaming Simulator API", version="1.0.0", lifespan=lifespan)
    if security.cors_allowed_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=list(security.cors_allowed_origins),
            allow_credentials=False,
            allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
            allow_headers=["Authorization", "Content-Type", "Idempotency-Key", "X-Request-ID"],
            expose_headers=["X-Request-ID", "X-Response-Time-Ms", "Retry-After"],
            max_age=600,
        )

    app.add_middleware(_BodyLimitMiddleware, limit=max_request_bytes)  # inside request_correlation: the 413 still gets request id + headers

    @app.middleware("http")
    async def request_correlation(request: Request, call_next: RequestResponseEndpoint) -> Response:
        candidate = request.headers.get("X-Request-ID")
        request_id = candidate if candidate and _REQUEST_ID.fullmatch(candidate) else str(uuid4())
        request.state.request_id = request_id
        content_length = request.headers.get("content-length")
        # Reject ambiguous framing/identity before any adapter sees the request.
        singular = ("authorization", "content-length", "content-type", "idempotency-key", "host")
        ambiguous = any(len(request.headers.getlist(name)) > 1 for name in singular)
        ambiguous |= content_length is not None and "transfer-encoding" in request.headers
        invalid_length = content_length is not None and (
            not content_length.isascii() or not content_length.isdecimal()
        )
        significant_length = (content_length or "0").lstrip("0") or "0"
        too_large = not invalid_length and (
            len(significant_length) > len(str(max_request_bytes))
            or int(significant_length) > max_request_bytes
        )
        if ambiguous or invalid_length:
            response: Response = JSONResponse(
                status_code=400,
                content={"error": {"code": "INVALID_REQUEST", "message": "Request headers are invalid or ambiguous", "request_id": request_id}},
            )
        elif too_large:
            response = JSONResponse(
                status_code=413,
                content={"error": {"code": "REQUEST_TOO_LARGE", "message": "Request exceeds the API body limit", "request_id": request_id}},
            )
        else:
            started = perf_counter()
            try:
                response = await call_next(request)
            except Exception as exc:  # noqa: BLE001 - outer HTTP error boundary must redact all unhandled failures
                # Never return tracebacks, vendor diagnostics or untrusted payloads.
                metrics.increment("api_unhandled_error_total")
                logging.getLogger(__name__).error(
                    "Unhandled API failure request_id=%s exception_type=%s",
                    request_id, type(exc).__name__,
                )
                response = JSONResponse(
                    status_code=500,
                    content={"error": {"code": "INTERNAL_ERROR", "message": "The request could not be completed", "request_id": request_id}},
                )
            response.headers["X-Response-Time-Ms"] = f"{(perf_counter() - started) * 1000.0:.2f}"
        response.headers["X-Request-ID"] = request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["X-Frame-Options"] = "DENY"
        if security.hsts_enabled:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response

    def error(
        request: Request,
        status: int,
        code: str,
        message: str,
        headers: dict[str, str] | None = None,
    ) -> JSONResponse:
        return JSONResponse(status_code=status, headers=headers, content={"error": ApiError(code=code, message=message, request_id=request.state.request_id).model_dump()})

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request: Request, _: RequestValidationError) -> JSONResponse:
        return error(request, 422, "INVALID_REQUEST", "Request validation failed")

    @app.exception_handler(OperationalStoreError)
    async def store_error(request: Request, exc: OperationalStoreError) -> JSONResponse:
        return error(request, 404 if "does not exist" in str(exc) else 409, "RUN_NOT_FOUND" if "does not exist" in str(exc) else "RUN_CONFLICT", "Simulation run is unavailable")

    @app.exception_handler(MeshStoreError)
    async def mesh_store_error(request: Request, _: MeshStoreError) -> JSONResponse:
        # Read endpoints have no mesh_call wrapper; mesh_call maps the same error identically.
        metrics.increment("mesh_store_error_total")
        return error(request, 503, "MESH_STORE_UNAVAILABLE", "Mesh state could not be read or written; nothing was executed")

    @app.exception_handler(ResultNotAvailableError)
    async def result_unavailable(
        request: Request,
        _: ResultNotAvailableError,
    ) -> JSONResponse:
        return error(
            request,
            409,
            "RESULT_NOT_AVAILABLE",
            "Simulation result is not available",
        )

    @app.exception_handler(AnalysisBusyError)
    async def analysis_busy(request: Request, _: AnalysisBusyError) -> JSONResponse:
        return error(
            request, 503, "ANALYSIS_BUSY", "Analysis capacity is busy. Retry shortly.",
            {"Retry-After": "2"},
        )

    @app.exception_handler(QuotaExceededError)
    async def quota_exceeded(request: Request, _: QuotaExceededError) -> JSONResponse:
        # The precise reason (no subscription, not in plan, quota) is available to admins via
        # /api/v1/billing/usage; the error body stays generic.
        return error(request, 402, "QUOTA_EXCEEDED", "Your plan does not allow this action")

    @app.exception_handler(FeatureNotInPlanError)
    async def feature_not_in_plan(request: Request, _: FeatureNotInPlanError) -> JSONResponse:
        return error(request, 402, "FEATURE_NOT_IN_PLAN", "Your plan does not include this feature")

    @app.exception_handler(TransientAdapterError)
    async def adapter_unavailable(
        request: Request,
        exc: TransientAdapterError,
    ) -> JSONResponse:
        if isinstance(exc, ExternalDependencyError):
            return error(
                request,
                503,
                exc.public_code,
                "A required external service cannot complete the request",
            )
        return error(
            request,
            503,
            "DEPENDENCY_TEMPORARILY_UNAVAILABLE",
            "A required service is temporarily unavailable",
        )

    @app.exception_handler(ExternalDependencyError)
    async def external_dependency_error(
        request: Request,
        exc: ExternalDependencyError,
    ) -> JSONResponse:
        return error(
            request,
            503,
            exc.public_code,
            "A required external service cannot complete the request",
        )

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, exc: HTTPException) -> JSONResponse:
        if exc.status_code == 403 and exc.detail == _MFA_REQUIRED:
            return error(request, 403, "MFA_REQUIRED", "Step-up (MFA) authentication is required for this action")
        if exc.status_code == 409 and isinstance(exc.detail, str) and exc.detail in _CONFLICT_CODES:
            return error(request, 409, exc.detail, _CONFLICT_CODES[exc.detail])
        code = (
            "AUTHENTICATION_REQUIRED"
            if exc.status_code == 401
            else "FORBIDDEN"
            if exc.status_code == 403
            else "APPROVAL_EXPIRED"
            if exc.status_code == 410
            else "RATE_LIMIT_EXCEEDED"
            if exc.status_code == 429
            else "REQUEST_TOO_LARGE"
            if exc.status_code == 413
            else "API_REQUEST_REJECTED"
        )
        message = (
            "Authentication is required."
            if exc.status_code == 401
            else "You do not have permission to perform this action."
            if exc.status_code == 403
            else "The review window for this simulation has closed."
            if exc.status_code == 410
            else "Request rate limit exceeded."
            if exc.status_code == 429
            else "Request exceeds the API body limit"
            if exc.status_code == 413
            else "Request cannot be completed"
        )
        return error(request, exc.status_code, code, message, dict(exc.headers or {}))

    async def emit(
        request: Request,
        event_type: SecurityEventType,
        result: str,
        identity: Principal | None = None,
        run_id: UUID | None = None,
        trace_id: UUID | None = None,
    ) -> None:
        await audit.append(
            SecurityAuditEvent(
                event_type=event_type,
                subject=identity.subject if identity else None,
                organization_id=identity.organization_id if identity else None,
                issuer=identity.issuer if identity else None,
                request_id=request.state.request_id,
                run_id=run_id,
                trace_id=trace_id,
                result=result,
            )
        )

    async def audit_ready() -> None:
        """Fail closed before a state change: an unwritable audit trail refuses the action (503), nothing is written."""
        probe = getattr(audit, "health_check", None)  # in-memory/null sinks cannot be unavailable
        if probe is not None:
            await probe()

    async def emit_committed(
        request: Request,
        event_type: SecurityEventType,
        result: str,
        identity: Principal | None = None,
        run_id: UUID | None = None,
        trace_id: UUID | None = None,
    ) -> None:
        """Audit a change that is already committed: a sink failure must not turn the real result into an error."""
        try:
            await emit(request, event_type, result, identity, run_id, trace_id)
        except Exception:  # noqa: BLE001 - committed state cannot be rolled back; record failure below.
            metrics.increment("audit_append_failed_total")
            _LOGGER.error(
                "security audit append failed after commit: event=%s request_id=%s run_id=%s",
                event_type.value,
                # Keep the log sink safe independently of upstream ID validation.
                str(request.state.request_id).replace("\r", "").replace("\n", ""),
                str(run_id).replace("\r", "").replace("\n", ""),
            )

    audited_denials: dict[tuple[str, str], int] = {}
    audited_successes: OrderedDict[str, float] = OrderedDict()

    async def deny(request: Request, key: str, policy: RateLimitPolicy, retry_after_seconds: int) -> NoReturn:
        metrics.increment("rate_limit_exceeded_total")  # every denial is counted ...
        window = int(monotonic() // policy.window_seconds)
        if audited_denials.get((policy.name, key)) != window:  # ... but audited once per bucket and window
            if len(audited_denials) >= _MAX_AUDITED_DENIALS:
                audited_denials.clear()
            audited_denials[(policy.name, key)] = window
            await emit(request, SecurityEventType.RATE_LIMIT_EXCEEDED, "limited")
        raise HTTPException(status_code=429, headers={"Retry-After": str(retry_after_seconds)})

    async def limit(request: Request, key: str, policy: RateLimitPolicy) -> None:
        if not security.rate_limit_enabled:
            return
        decision = await limiter.consume(key, policy)
        if not decision.allowed:
            await deny(request, key, policy, decision.retry_after_seconds)

    async def own_run(request: Request, identity: Principal, run_id: UUID) -> SimulationRun:
        """Load a run only inside the caller's organization (complete tenant mediation).

        Cross-organization access is audited as a denial but answered as 404, identical to
        an unknown identifier, so run IDs cannot be enumerated across tenants.
        """
        try:
            return await simulation_service.get_scoped(run_id, identity.organization_id)
        except CrossOrganizationAccessError:
            # Only a real tenant-boundary probe is recorded as a denial; a mistyped or unknown
            # identifier (a plain OperationalStoreError) is an ordinary 404 and is not.
            metrics.increment("cross_organization_denied_total")
            await emit(request, SecurityEventType.AUTHORIZATION_DENIED, "denied", identity, run_id)
            raise

    async def principal(request: Request, authorization: str | None = Header(default=None)) -> Principal:
        host = client_address(
            request.client.host if request.client else None,
            request.headers.get("x-forwarded-for"),
            security.trusted_proxy_hops,
        )
        network_key = sha256(host.encode("utf-8")).hexdigest()[:24]
        auth_policy = RateLimitPolicy("authentication", security.auth_requests_per_minute)
        # The address bucket counts authentication FAILURES only, so valid users behind one NAT cannot
        # lock each other out. Limiters without ``peek`` keep the old behaviour: every request consumes.
        counts_failures_only = security.rate_limit_enabled and hasattr(limiter, "peek")
        if counts_failures_only:
            gate = await cast(PeekableRateLimiter, limiter).peek(network_key, auth_policy)
            if not gate.allowed:
                await deny(request, network_key, auth_policy, gate.retry_after_seconds)
        else:
            await limit(request, network_key, auth_policy)

        async def count_failure() -> None:
            if counts_failures_only:
                await limiter.consume(network_key, auth_policy)

        try:
            identity = await authenticator.authenticate(authorization)
        except (AuthenticationError, PermissionError) as exc:
            await count_failure()
            metrics.increment("authentication_failure_total")
            await emit(request, SecurityEventType.AUTHENTICATION_FAILURE, "failed")
            raise HTTPException(status_code=401, detail="Authentication is required") from exc
        # A logged-out token is refused even though its signature and expiry are still valid.
        # A store failure raises (HTTP 503): fail closed rather than accept a possibly revoked token.
        if (
            token_revocations is not None
            and identity.token_id is not None
            and await token_revocations.is_revoked(identity.token_id)
        ):
            await count_failure()
            metrics.increment("authentication_failure_total")
            await emit(request, SecurityEventType.AUTHENTICATION_FAILURE, "failed", identity)
            raise HTTPException(status_code=401, detail="Authentication is required")
        metrics.increment("authentication_success_total")
        # One fsynced audit line per token per window, not per request: a busy client would
        # otherwise turn every GET into a durable write. Failures stay audited every time.
        now = monotonic()
        token_key = f"{identity.organization_id}:{identity.subject}:" + (
            identity.token_id or sha256((authorization or "").encode("utf-8")).hexdigest()
        )
        seen = audited_successes.get(token_key)
        if seen is None or now - seen >= _SUCCESS_AUDIT_WINDOW_SECONDS:
            audited_successes[token_key] = now
            audited_successes.move_to_end(token_key)
            while len(audited_successes) > _MAX_AUDITED_SUCCESSES:
                audited_successes.popitem(last=False)
            await emit(request, SecurityEventType.AUTHENTICATION_SUCCESS, "succeeded", identity)
        # Per-user budget, keyed by tenant + subject so it is independent of the network address
        # (shared NAT, proxies) and one tenant's user can never spend another tenant's budget.
        await limit(
            request,
            f"{identity.organization_id}:{identity.subject}",
            RateLimitPolicy("user", security.user_requests_per_minute),
        )
        return identity

    def require(permission: Permission) -> Callable[..., Awaitable[Principal]]:
        async def dependency(request: Request, identity: Principal = Depends(principal)) -> Principal:  # noqa: B008
            try:
                if control_plane is not None and permission not in {Permission.ORGANIZATION_MANAGE, Permission.COMPLIANCE_READ}:
                    identity = await control_plane.attenuate(identity)
                authorize(identity, permission)
            except AuthorizationError:
                metrics.increment("authorization_denied_total")
                await emit(request, SecurityEventType.AUTHORIZATION_DENIED, "denied", identity)
                raise HTTPException(status_code=403, detail="Authorization is insufficient")
            return identity
        return dependency

    install_control_plane_routes(
        app, control_plane, require=require, principal=principal, throttle=limit,
        record=emit, error=error, audit_ready=audit_ready, committed=emit_committed,
        mfa_required=security.mfa_required_for_sensitive_actions,
    )
    async def provider_committed(request: Request, org: str, result: str) -> None:
        try:
            await audit.append(SecurityAuditEvent(event_type=SecurityEventType.BILLING_CHANGED,
                organization_id=org, subject="stripe-webhook", issuer="https://api.stripe.com",
                request_id=request.state.request_id, source="api", result="succeeded" if result == "succeeded" else "failed"))
        except Exception:  # noqa: BLE001 - state already committed; the provider must not be told it was rolled back
            metrics.increment("audit_append_failed_total")
            _LOGGER.error("Committed billing update audit append failed")

    install_billing_routes(app, billing_service, require=require, throttle=limit, record=emit,
        error=error, audit_ready=audit_ready, committed=emit_committed,
        mfa_required=security.mfa_required_for_sensitive_actions, provider_committed=provider_committed)
    install_automation_routes(app, automation_service, require=require, throttle=limit, record=emit,
        error=error, audit_ready=audit_ready, committed=emit_committed,
        mfa_required=security.mfa_required_for_sensitive_actions)
    install_operations_routes(
        app, detection_service, inventory_service,
        require=require, throttle=limit, record=emit, error=error,
        audit_ready=audit_ready, committed=emit_committed,
        mfa_required=security.mfa_required_for_sensitive_actions,
    )

    @app.get("/health", tags=["health"])
    async def health() -> dict[str, object]:
        return (await health_service.health()).model_dump()

    readiness_state: dict[str, Any] = {"at": float("-inf"), "result": None, "inflight": None}

    async def cached_readiness() -> HealthStatus:
        """Public, unauthenticated probe: one real computation per window, shared by concurrent callers."""
        if readiness_state["result"] is not None and monotonic() - readiness_state["at"] < _READINESS_CACHE_SECONDS:
            return cast(HealthStatus, readiness_state["result"])
        inflight = readiness_state["inflight"]
        if inflight is None:
            inflight = asyncio.ensure_future(health_service.readiness())
            readiness_state["inflight"] = inflight
        try:
            result = cast(HealthStatus, await asyncio.shield(inflight))
        finally:
            if inflight.done() and readiness_state["inflight"] is inflight:
                readiness_state["inflight"] = None
        readiness_state["result"], readiness_state["at"] = result, monotonic()
        return result

    @app.get("/readiness", tags=["health"])
    async def readiness(response: Response) -> dict[str, object]:
        result = await cached_readiness()
        if result.status != "ok":
            response.status_code = 503
        return result.model_dump()

    @app.get("/api/v1/identity", tags=["identity"])
    async def current_identity(
        identity: Principal = Depends(principal),  # noqa: B008
    ) -> dict[str, object]:
        if control_plane is not None:
            original = identity.permissions
            try:
                identity = await control_plane.attenuate(identity)
            except AuthorizationError:
                identity = identity.model_copy(update={"permissions": frozenset()})
            if Permission.ORGANIZATION_MANAGE.value in original:
                identity = identity.model_copy(update={"permissions": identity.permissions | {Permission.ORGANIZATION_MANAGE.value}})
        return identity.model_dump(mode="json")

    @app.post("/api/v1/logout", status_code=204, tags=["identity"])
    async def logout(
        request: Request,
        identity: Principal = Depends(principal),  # noqa: B008
    ) -> Response:
        await sessions.logout(identity)
        await emit_committed(request, SecurityEventType.LOGOUT, "succeeded", identity)
        return Response(status_code=204)

    def _run_admission(organization_id: str) -> Admit | None:
        """Atomic quota gate run before a run is persisted; ``None`` keeps the unmetered behaviour."""
        if entitlements is None:
            return None
        gate = entitlements

        async def admit(event_ids: tuple[str, ...]) -> int:
            return await gate.consume_many(organization_id, Metric.SIMULATION_RUN, event_ids)

        return admit

    @app.post("/api/v1/simulations", status_code=202, tags=["simulations"])
    async def create_simulation(
        request: Request,
        body: CreateSimulationRequest,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
        identity: Principal = Depends(require(Permission.SIMULATION_CREATE)),  # noqa: B008
    ) -> dict[str, object]:
        await limit(request, f"{identity.organization_id}:{identity.subject}", RateLimitPolicy("simulation_create", security.simulation_creates_per_minute))
        await audit_ready()
        try:
            run, created = await simulation_service.create(
                body.scenario_id,
                identity.subject,
                idempotency_key,
                request.state.request_id,
                identity.organization_id,
                _run_admission(identity.organization_id),
            )
            if created:  # a replay is neither counted nor audited again (as in the batch endpoint)
                metrics.increment("simulation_created_total")
                await emit_committed(request, SecurityEventType.SIMULATION_CREATED, "succeeded", identity, run.run_id)
            return {**_run_response(run), "created": created}
        except ValueError as exc:
            raise HTTPException(status_code=422, detail="Scenario is not configured") from exc

    @app.post("/api/v1/simulations/batch", status_code=202, tags=["simulations"])
    async def create_simulation_batch(
        request: Request,
        body: BatchCreateSimulationRequest,
        idempotency_key: str = Header(alias="Idempotency-Key"),
        identity: Principal = Depends(require(Permission.SIMULATION_CREATE)),  # noqa: B008
    ) -> dict[str, object]:
        """Queue at most ten isolated simulations; final approval remains per run."""
        await limit(
            request,
            f"{identity.organization_id}:{identity.subject}",
            RateLimitPolicy("simulation_create", security.simulation_creates_per_minute),
        )
        await audit_ready()
        try:
            created_runs = await simulation_service.create_batch(
                body.scenario_ids,
                body.count,
                identity.subject,
                idempotency_key,
                request.state.request_id,
                identity.organization_id,
                _run_admission(identity.organization_id),
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail="Batch request is invalid") from exc
        runs = [run for run, _ in created_runs]
        for run, created in created_runs:
            if not created:  # an idempotent replay is neither counted, recorded nor audited again
                continue
            metrics.increment("simulation_created_total")
            await emit_committed(
                request,
                SecurityEventType.SIMULATION_CREATED,
                "succeeded",
                identity,
                run.run_id,
            )
        return {"items": [_run_response(run) for run in runs], "count": len(runs)}

    @app.get("/api/v1/scenarios", tags=["scenarios"])
    async def scenarios(_: Principal = Depends(require(Permission.SIMULATION_READ))) -> dict[str, object]:  # noqa: B008
        return {"items": [{"scenario_id": scenario_id} for scenario_id in simulation_service.scenarios()]}

    @app.get("/api/v1/simulations", tags=["simulations"])
    async def list_simulations(
        limit: int = Query(50, ge=1, le=200),
        offset: int = Query(0, ge=0, le=1_000_000),
        status: SimulationRunStatus | None = None,
        identity: Principal = Depends(require(Permission.SIMULATION_READ)),  # noqa: B008
    ) -> dict[str, object]:
        runs = await simulation_service.list(limit, offset, status, identity.organization_id)
        return {"items": [_run_response(run) for run in runs], "limit": limit, "offset": offset}

    @app.get("/api/v1/simulations/summary", tags=["simulations"])
    async def simulation_summary(
        identity: Principal = Depends(require(Permission.SIMULATION_READ)),  # noqa: B008
        risk_identity: Principal = Depends(require(Permission.RISK_READ)),  # noqa: B008
    ) -> dict[str, object]:
        return (await simulation_service.summary(identity.organization_id)).model_dump(mode="json")

    @app.get("/api/v1/simulations/{run_id}", tags=["simulations"])
    async def get_simulation(
        request: Request,
        run_id: UUID,
        identity: Principal = Depends(require(Permission.SIMULATION_READ)),  # noqa: B008
    ) -> dict[str, object]:
        return _run_response(await own_run(request, identity, run_id))

    @app.post("/api/v1/simulations/{run_id}/cancel", tags=["simulations"])
    async def cancel_simulation(
        request: Request,
        run_id: UUID,
        identity: Principal = Depends(require(Permission.SIMULATION_CANCEL)),  # noqa: B008
    ) -> dict[str, object]:
        if cancellation_service is None:
            raise HTTPException(status_code=409, detail="CANCELLATION_NOT_CONFIGURED")
        await own_run(request, identity, run_id)
        await limit(
            request,
            f"{identity.organization_id}:{identity.subject}",
            RateLimitPolicy("simulation_cancel", security.simulation_creates_per_minute),
        )
        await audit_ready()
        cancelled = await cancellation_service.cancel(run_id, identity.subject)
        await emit_committed(
            request,
            SecurityEventType.SIMULATION_CANCELLED,
            "succeeded",
            identity,
            run_id,
            cancelled.trace_id,
        )
        return _run_response(cancelled)

    @app.get("/api/v1/simulations/{run_id}/events", tags=["audit"])
    async def simulation_events(
        request: Request,
        run_id: UUID,
        identity: Principal = Depends(require(Permission.AUDIT_READ)),  # noqa: B008
    ) -> dict[str, object]:
        await own_run(request, identity, run_id)
        events = await simulation_service.events(run_id)
        return {
            "items": [
                {
                    "event_id": str(event.event_id),
                    "timestamp": event.timestamp.isoformat(),
                    "event_type": event.event_type,
                    "status": event.status,
                }
                for event in events
            ]
        }

    @app.post("/api/v1/simulations/{run_id}/approval", tags=["approval"])
    async def approve(
        request: Request,
        run_id: UUID,
        body: ApprovalRequest,
        identity: Principal = Depends(principal),  # noqa: B008
    ) -> dict[str, object]:
        permission = Permission.SIMULATION_APPROVE if body.decision is ApprovalDecision.APPROVED else Permission.SIMULATION_REJECT
        try:
            authorize(identity, permission)
        except AuthorizationError as exc:
            metrics.increment("authorization_denied_total")
            metrics.increment("approval_denied_total")
            await emit(request, SecurityEventType.AUTHORIZATION_DENIED, "denied", identity, run_id)
            raise HTTPException(status_code=403, detail="Authorization is insufficient") from exc
        if security.mfa_required_for_sensitive_actions and not identity.authentication.mfa_satisfied:
            metrics.increment("approval_denied_total")
            metrics.increment("mfa_failure_total")
            await emit(request, SecurityEventType.MFA_FAILURE, "denied", identity, run_id)
            raise HTTPException(status_code=403, detail=_MFA_REQUIRED)
        await own_run(request, identity, run_id)
        await limit(request, f"{identity.organization_id}:{identity.subject}", RateLimitPolicy("approval", security.approval_requests_per_minute))
        await audit_ready()
        try:
            # Only an approval is gated on the review package: a human must always be able to reject.
            if review_service is not None and body.decision is ApprovalDecision.APPROVED:
                review_package = await review_service.get(run_id)
                if (
                    review_package.automated_preapproval.status
                    is not PreApprovalStatus.RECOMMENDED
                ):
                    raise HTTPException(status_code=409, detail="APPROVAL_BLOCKED")
            approved_run = await approval_service.decide(
                str(run_id),
                body.decision,
                identity.subject,
                body.reason,
            )
            event_type = SecurityEventType.APPROVAL_APPROVED if body.decision is ApprovalDecision.APPROVED else SecurityEventType.APPROVAL_REJECTED
            await emit_committed(request, event_type, "succeeded", identity, run_id)
            return _run_response(approved_run)
        except ApprovalExpiredError as exc:
            metrics.increment("approval_expired_total")
            await emit(request, SecurityEventType.APPROVAL_EXPIRED, "denied", identity, run_id)
            raise HTTPException(status_code=410, detail="Approval window has closed") from exc
        except ApprovalRequiredError as exc:
            raise HTTPException(status_code=409, detail="APPROVAL_STATE_CONFLICT") from exc

    @app.get("/api/v1/simulations/{run_id}/risk", tags=["analysis"])
    async def risk(
        request: Request,
        run_id: UUID,
        identity: Principal = Depends(require(Permission.RISK_READ)),  # noqa: B008
    ) -> dict[str, object]:
        await own_run(request, identity, run_id)
        result = await load_result(run_id)
        return {
            "risk_before": result.risk.score,
            "risk_after": result.verification.risk_after,
            "risk_delta": result.verification.risk_reduction,
            "breakdown": result.risk.breakdown.model_dump(mode="json"),
        }

    async def load_result(run_id: UUID) -> SimulationArtifacts:
        """Load immutable worker output; legacy compositions remain explicitly unavailable."""
        if result_service is None:
            await simulation_service.get(str(run_id))
            raise ResultNotAvailableError("Simulation result persistence is not configured")
        return await result_service.get(run_id)

    @app.get("/api/v1/simulations/{run_id}/attack-paths", tags=["analysis"])
    async def attack_paths(request: Request, run_id: UUID, identity: Principal = Depends(require(Permission.ATTACK_PATH_READ))) -> dict[str, object]:  # noqa: B008
        await own_run(request, identity, run_id)
        result = await load_result(run_id)
        return {"items": [path.model_dump(mode="json") for path in result.attack_paths]}

    @app.get("/api/v1/simulations/{run_id}/exposure", tags=["analysis"])
    async def exposure(
        request: Request,
        run_id: UUID,
        identity: Principal = Depends(require(Permission.ATTACK_PATH_READ)),  # noqa: B008
    ) -> dict[str, object]:
        """Choke Points, minimum cut and single points of failure for the run's topology."""
        run = await own_run(request, identity, run_id)
        if exposure_service is None:
            raise ResultNotAvailableError("Exposure analysis is not configured")
        await limit(
            request,
            f"{identity.organization_id}:{identity.subject}",
            RateLimitPolicy("analysis", security.analysis_requests_per_minute),
        )
        if entitlements is not None:
            await entitlements.require_feature_current(identity.organization_id, "choke_points")
            # Counted once per run: re-opening the tab replays the same event and is not charged.
            await entitlements.consume(identity.organization_id, Metric.EXPOSURE_ANALYSIS, f"exposure:{run.run_id}")
        # CPU-bound graph analysis: run it off the event loop so health checks and every other
        # request keep being served while it computes.
        return await asyncio.to_thread(exposure_service.analyse, run.scenario_id)

    @app.get("/api/v1/simulations/{run_id}/blast-radius", tags=["analysis"])
    async def blast_radius(request: Request, run_id: UUID, identity: Principal = Depends(require(Permission.BLAST_RADIUS_READ))) -> dict[str, object]:  # noqa: B008
        await own_run(request, identity, run_id)
        result = await load_result(run_id)
        return result.blast_radius.model_dump(mode="json")

    @app.get("/api/v1/simulations/{run_id}/remediations", tags=["remediation"])
    async def remediations(request: Request, run_id: UUID, identity: Principal = Depends(require(Permission.REMEDIATION_READ))) -> dict[str, object]:  # noqa: B008
        await own_run(request, identity, run_id)
        result = await load_result(run_id)
        return {
            "items": [item.model_dump(mode="json") for item in result.remediations],
            "artifacts": [
                item.model_dump(mode="json") for item in result.remediation_artifacts
            ],
        }

    @app.get("/api/v1/simulations/{run_id}/review", tags=["remediation"])
    async def review(
        request: Request,
        run_id: UUID,
        identity: Principal = Depends(require(Permission.REMEDIATION_READ)),  # noqa: B008
    ) -> dict[str, object]:
        """Return the exact countermeasure evidence available to the human reviewer."""
        await own_run(request, identity, run_id)
        if review_service is None:
            await simulation_service.get(str(run_id))
            raise ResultNotAvailableError("Simulation review persistence is not configured")
        package = await review_service.get(run_id)
        return package.model_dump(mode="json")

    @app.get("/api/v1/simulations/{run_id}/verification", tags=["verification"])
    async def verification(request: Request, run_id: UUID, identity: Principal = Depends(require(Permission.VERIFICATION_READ))) -> dict[str, object]:  # noqa: B008
        await own_run(request, identity, run_id)
        result = await load_result(run_id)
        return result.verification.model_dump(mode="json")

    @app.get("/api/v1/simulations/{run_id}/report", tags=["reports"])
    async def report(request: Request, run_id: UUID, format: str = "markdown", identity: Principal = Depends(require(Permission.REPORT_READ))) -> dict[str, str]:  # noqa: B008
        if format != "markdown":
            raise HTTPException(status_code=422, detail="Only markdown reports are supported")
        await own_run(request, identity, run_id)
        result = await load_result(run_id)
        return {"format": "markdown", "content": result.report_markdown}

    @app.post("/api/v1/inventory/validate", tags=["inventory"], response_model=None)
    async def inventory_validate(
        request: Request,
        bundle: InventoryBundle,
        identity: Principal = Depends(require(Permission.INVENTORY_WRITE)),  # noqa: B008
    ) -> dict[str, object] | JSONResponse:
        if inventory_service is None:
            raise ResultNotAvailableError("Inventory is not configured")
        await limit(
            request, f"{identity.organization_id}:{identity.subject}",
            RateLimitPolicy("inventory_write", security.admin_requests_per_minute),
        )
        try:
            return await inventory_service.preview_import(identity.organization_id, bundle)
        except InventoryLimitError:
            return error(request, 422, "INVENTORY_SIZE_LIMIT", "The import would exceed your organization's inventory size limit")
        except InventoryIntegrityError:
            return error(request, 422, "INVENTORY_INTEGRITY", "A relationship or finding references an asset that is not in your inventory")
        except OperationalStoreError:
            return error(request, 503, "INVENTORY_STORE_UNAVAILABLE", "The inventory store is temporarily unavailable")

    @app.post("/api/v1/inventory/import", status_code=201, tags=["inventory"], response_model=None)
    async def inventory_import(
        request: Request,
        bundle: InventoryBundle,
        identity: Principal = Depends(require(Permission.INVENTORY_WRITE)),  # noqa: B008
    ) -> JSONResponse | dict[str, object]:
        """Merge operator-supplied assets, relationships and findings into the caller's inventory."""
        if inventory_service is None:
            raise ResultNotAvailableError("Inventory is not configured")
        await limit(
            request,
            f"{identity.organization_id}:{identity.subject}",
            RateLimitPolicy("inventory_write", security.admin_requests_per_minute),
        )
        await audit_ready()
        try:
            receipt = await inventory_service.import_bundle(identity.organization_id, bundle)
        except InventoryLimitError:
            return error(request, 422, "INVENTORY_SIZE_LIMIT", "The import would exceed your organization's inventory size limit")
        except InventoryIntegrityError:
            return error(
                request,
                422,
                "INVENTORY_INTEGRITY",
                "A relationship or finding references an asset that is not in your inventory",
            )
        except OperationalStoreError:
            return error(request, 503, "INVENTORY_STORE_UNAVAILABLE", "The inventory store is temporarily unavailable; nothing was written")
        await emit_committed(request, SecurityEventType.INVENTORY_CHANGED, "succeeded", identity)
        return receipt.model_dump(mode="json")

    @app.get("/api/v1/inventory", tags=["inventory"])
    async def inventory_summary(
        request: Request,
        identity: Principal = Depends(require(Permission.INVENTORY_READ)),  # noqa: B008
    ) -> dict[str, object]:
        """Counts, durability and threat-intelligence freshness for the caller's inventory."""
        if inventory_service is None:
            raise ResultNotAvailableError("Inventory is not configured")
        return await inventory_service.summary(identity.organization_id)

    @app.get("/api/v1/inventory/findings", tags=["inventory"], response_model=None)
    async def inventory_findings(
        request: Request,
        asset_id: UUID | None = None,
        query: str = Query(default="", max_length=128),
        limit_items: int = Query(default=50, alias="limit", ge=1, le=100),
        offset: int = Query(default=0, ge=0, le=200_000),
        identity: Principal = Depends(require(Permission.INVENTORY_READ)),  # noqa: B008
    ) -> JSONResponse | dict[str, object]:
        """A bounded, literal-searchable page of the authenticated tenant's finding evidence."""
        if inventory_service is None:
            raise ResultNotAvailableError("Inventory is not configured")
        await limit(request, f"{identity.organization_id}:{identity.subject}",
                    RateLimitPolicy("analysis", security.analysis_requests_per_minute))
        try:
            return await inventory_service.findings(identity.organization_id, asset_id=asset_id,
                                                    query=query, limit=limit_items, offset=offset)
        except ValueError:
            return error(request, 422, "INVALID_FINDING_QUERY", "Finding query must be bounded text without control characters")

    @app.get("/api/v1/inventory/priorities", tags=["inventory"])
    async def inventory_priorities(
        request: Request,
        limit_items: int = Query(default=50, alias="limit", ge=1, le=200),
        identity: Principal = Depends(require(Permission.INVENTORY_READ)),  # noqa: B008
    ) -> dict[str, object]:
        """Explainable remediation priorities over the caller's inventory (EPSS/KEV/CVSS/exposure)."""
        if inventory_service is None:
            raise ResultNotAvailableError("Inventory is not configured")
        await limit(
            request,
            f"{identity.organization_id}:{identity.subject}",
            RateLimitPolicy("analysis", security.analysis_requests_per_minute),
        )
        return await inventory_service.priorities(identity.organization_id, limit=limit_items)

    @app.get("/api/v1/inventory/graph", tags=["inventory"])
    async def inventory_graph(
        request: Request,
        identity: Principal = Depends(require(Permission.INVENTORY_READ)),  # noqa: B008
    ) -> dict[str, object]:
        """The caller organization's topology (assets, typed edges, finding counts) for the graph view."""
        if inventory_service is None:
            raise ResultNotAvailableError("Inventory is not configured")
        await limit(
            request,
            f"{identity.organization_id}:{identity.subject}",
            RateLimitPolicy("analysis", security.analysis_requests_per_minute),
        )
        return await inventory_service.graph(identity.organization_id)

    @app.get("/api/v1/inventory/exposure", tags=["inventory"])
    async def inventory_exposure(
        request: Request,
        identity: Principal = Depends(require(Permission.INVENTORY_READ)),  # noqa: B008
    ) -> dict[str, object]:
        """Choke Points and attack-route analysis over the caller's own inventory."""
        if inventory_service is None:
            raise ResultNotAvailableError("Inventory is not configured")
        await limit(
            request,
            f"{identity.organization_id}:{identity.subject}",
            RateLimitPolicy("analysis", security.analysis_requests_per_minute),
        )
        return await inventory_service.exposure(identity.organization_id)

    @app.delete("/api/v1/inventory/assets/{asset_id}", status_code=204, tags=["inventory"], response_model=None)
    async def inventory_delete_asset(
        request: Request,
        asset_id: UUID,
        identity: Principal = Depends(require(Permission.INVENTORY_WRITE)),  # noqa: B008
    ) -> Response:
        """Remove an asset with its relationships and findings; unknown ids are an ordinary 404."""
        if inventory_service is None:
            raise ResultNotAvailableError("Inventory is not configured")
        await limit(
            request,
            f"{identity.organization_id}:{identity.subject}",
            RateLimitPolicy("inventory_write", security.admin_requests_per_minute),
        )
        await audit_ready()
        try:
            if detection_service is None:
                removed = await inventory_service.delete_asset(identity.organization_id, asset_id)
            else:
                async with detection_service.guard_asset_delete(identity.organization_id, asset_id):
                    removed = await inventory_service.delete_asset(identity.organization_id, asset_id)
        except InventoryIntegrityError:
            return error(request, 409, "ASSET_REFERENCED", "Asset is referenced by retained evidence and cannot be removed")
        except OperationalStoreError:
            return error(request, 503, "INVENTORY_STORE_UNAVAILABLE", "The inventory store is temporarily unavailable; nothing was written")
        if not removed:
            return error(request, 404, "ASSET_NOT_FOUND", "Asset is not in your inventory")
        await emit_committed(request, SecurityEventType.INVENTORY_CHANGED, "succeeded", identity)
        return Response(status_code=204)

    @app.get("/api/v1/attack/catalog", tags=["attack"])
    async def attack_catalog(
        identity: Principal = Depends(require(Permission.SIMULATION_READ)),  # noqa: B008
    ) -> dict[str, object]:
        """Which official ATT&CK release is loaded, with its provenance; never a made-up version."""
        if attack_source is None:
            raise ResultNotAvailableError("ATT&CK catalog is not configured")
        status = attack_source.status()
        return {
            "available": status.available, "domain": "enterprise-attack", "version": status.version,
            "techniques": status.techniques, "source_url": status.source_url, "source_sha256": status.source_sha256,
            "built_at": status.built_at, "age_days": status.age_days, "error": status.error,
        }

    @app.get("/api/v1/attack/techniques/{technique_id}", tags=["attack"], response_model=None)
    async def attack_technique(
        request: Request,
        technique_id: str,
        identity: Principal = Depends(require(Permission.SIMULATION_READ)),  # noqa: B008
    ) -> JSONResponse | dict[str, object]:
        if attack_source is None:
            raise ResultNotAvailableError("ATT&CK catalog is not configured")
        if re.fullmatch(r"T\d{4}(\.\d{3})?", technique_id) is None:
            return error(request, 422, "INVALID_TECHNIQUE_ID", "Technique ids look like T1530 or T1055.011")
        status = attack_source.status()
        technique = attack_source.technique(technique_id)
        if not status.available:
            return error(request, 409, "ATTACK_CATALOG_UNAVAILABLE", "No ATT&CK catalog is loaded")
        if technique is None:
            return error(request, 404, "TECHNIQUE_NOT_FOUND", "The loaded catalog has no such technique")
        return {"catalog_version": status.version, "source_sha256": status.source_sha256, **technique.model_dump(mode="json")}

    # -- Autonomous Mesh Defense -----------------------------------------------------------------
    def mesh() -> MeshService:
        if mesh_service is None:
            raise ResultNotAvailableError("Mesh defense is not configured")
        return mesh_service

    async def mesh_call(
        request: Request, identity: Principal, action: Callable[[], Awaitable[T]], event: SecurityEventType
    ) -> T | JSONResponse:
        """Run one mesh operation, mapping domain failures to stable, non-leaking API errors."""
        await audit_ready()
        try:
            result = await action()
        except MeshNotConfigured:
            return error(request, 409, "MESH_NOT_CONFIGURED", "No authorised connector or policy exists for your organization")
        except ScopeError:
            metrics.increment("authorization_denied_total")
            await emit(request, SecurityEventType.AUTHORIZATION_DENIED, "denied", identity)
            return error(request, 403, "MESH_OUT_OF_SCOPE", "The asset is not inside your authorised scope")
        except IncidentNotFound:
            return error(request, 404, "INCIDENT_NOT_FOUND", "Incident is not in your organization")
        except AdapterError:
            metrics.increment("mesh_connector_error_total")
            return error(request, 502, "MESH_CONNECTOR_ERROR", "The connector failed; any interrupted incident was blocked for review")
        except ApproverRejected:
            metrics.increment("authorization_denied_total")
            await emit(request, SecurityEventType.AUTHORIZATION_DENIED, "denied", identity)
            return error(request, 403, "APPROVER_IDENTITY_UNSUPPORTED", "Your identity cannot be recorded as an approver")
        except AuditUnavailable:
            metrics.increment("mesh_audit_unavailable_total")
            return error(request, 503, "MESH_AUDIT_UNAVAILABLE", "The audit chain failed verification; nothing was executed")
        except InvalidIncidentState:
            return error(request, 409, "INCIDENT_STATE", "The operation does not apply to the incident's current state")
        except MeshStoreError:
            metrics.increment("mesh_store_error_total")
            return error(request, 503, "MESH_STORE_UNAVAILABLE", "Mesh state could not be read or written; nothing was executed")
        if event is SecurityEventType.MESH_APPROVED and isinstance(result, Incident) and result.state is IncidentState.AWAITING_APPROVAL:
            # The orchestrator refused (e.g. wrong artifact hash): nothing was approved, so it is audited as denied.
            await emit(request, event, "denied", identity)
            return error(request, 409, "APPROVAL_NOT_ACCEPTED", f"The approval does not apply: {result.refusal or 'see the incident history'}")
        await emit_committed(request, event, "succeeded", identity)
        metrics.increment(f"mesh_{event.value.split('.')[1]}_total")
        for item in result if isinstance(result, list) else [result]:
            if isinstance(item, Incident):
                metrics.increment(f"mesh_incident_{item.state.value.lower()}_total")
        return result

    @app.get("/api/v1/mesh/incidents", tags=["mesh"])
    async def mesh_incidents(
        limit_items: int = Query(default=100, ge=1, le=500, alias="limit"),
        offset: int = Query(default=0, ge=0, le=1_000_000),
        identity: Principal = Depends(require(Permission.MESH_READ)),  # noqa: B008
    ) -> dict[str, object]:
        """Incidents of the caller organization, most recently updated first (persisted, tenant-scoped)."""
        found, total = await mesh().incidents(identity.organization_id, limit_items, offset)
        return {"incidents": [i.model_dump(mode="json") for i in found], "total": total, "limit": limit_items, "offset": offset}

    @app.get("/api/v1/mesh/incidents/{incident_id}", tags=["mesh"], response_model=None)
    async def mesh_incident(
        request: Request,
        incident_id: UUID,
        identity: Principal = Depends(require(Permission.MESH_READ)),  # noqa: B008
    ) -> JSONResponse | dict[str, object]:
        try:
            return (await mesh().incident(identity.organization_id, incident_id)).model_dump(mode="json")
        except IncidentNotFound:
            return error(request, 404, "INCIDENT_NOT_FOUND", "Incident is not in your organization")

    @app.get("/api/v1/mesh/status", tags=["mesh"])
    async def mesh_status(
        identity: Principal = Depends(require(Permission.MESH_READ)),  # noqa: B008
    ) -> dict[str, Any]:
        """The caller organization's authorised scope and policy expiry (an expired policy denies everything)."""
        return mesh().status(identity.organization_id)

    @app.get("/api/v1/mesh/audit", tags=["mesh"])
    async def mesh_audit(
        request: Request,
        limit_items: int = Query(default=100, ge=1, le=500, alias="limit"),
        identity: Principal = Depends(require(Permission.MESH_READ)),  # noqa: B008
    ) -> AuditReport:
        """Hash-chained mesh audit trail of the caller organization, with chain integrity."""
        await limit(
            request,
            f"{identity.organization_id}:{identity.subject}",
            RateLimitPolicy("analysis", security.analysis_requests_per_minute),
        )
        return await mesh().audit(identity.organization_id, limit_items)

    @app.post("/api/v1/mesh/scan", tags=["mesh"], response_model=None)
    async def mesh_scan(
        request: Request,
        body: MeshScanRequest,
        identity: Principal = Depends(require(Permission.MESH_OPERATE)),  # noqa: B008
    ) -> JSONResponse | dict[str, object]:
        """Scan one authorised asset; validated low-risk fixes run, the rest wait for a human."""
        await limit(
            request,
            f"{identity.organization_id}:{identity.subject}",
            RateLimitPolicy("mesh_operate", security.admin_requests_per_minute),
        )
        out = await mesh_call(request, identity, lambda: mesh().scan(identity.organization_id, body.asset_id), SecurityEventType.MESH_SCANNED)
        if isinstance(out, JSONResponse):
            return out
        return {"incidents": [i.model_dump(mode="json") for i in out]}

    @app.post("/api/v1/mesh/incidents/{incident_id}/approve", tags=["mesh"], response_model=None)
    async def mesh_approve(
        request: Request,
        incident_id: UUID,
        body: MeshApproveRequest,
        identity: Principal = Depends(require(Permission.MESH_OPERATE)),  # noqa: B008
    ) -> JSONResponse | dict[str, object]:
        """Approve exactly the artifact hash the caller saw; the approver is the authenticated subject."""
        if security.mfa_required_for_sensitive_actions and not identity.authentication.mfa_satisfied:
            # Approving a mesh artifact authorises a change to a real asset: same step-up as run approval.
            metrics.increment("mfa_failure_total")
            await emit(request, SecurityEventType.MFA_FAILURE, "denied", identity)
            raise HTTPException(status_code=403, detail=_MFA_REQUIRED)
        await limit(
            request,
            f"{identity.organization_id}:{identity.subject}",
            RateLimitPolicy("mesh_operate", security.admin_requests_per_minute),
        )
        out = await mesh_call(
            request,
            identity,
            lambda: mesh().approve(identity.organization_id, incident_id, identity.subject, body.artifact_sha256),
            SecurityEventType.MESH_APPROVED,
        )
        if isinstance(out, JSONResponse):
            return out
        return out.model_dump(mode="json")

    @app.post("/api/v1/mesh/incidents/{incident_id}/monitor", tags=["mesh"], response_model=None)
    async def mesh_monitor(
        request: Request,
        incident_id: UUID,
        identity: Principal = Depends(require(Permission.MESH_OPERATE)),  # noqa: B008
    ) -> JSONResponse | dict[str, object]:
        """Observation tick: re-checks a verified fix, detects recurrence, closes it after the window."""
        await limit(
            request,
            f"{identity.organization_id}:{identity.subject}",
            RateLimitPolicy("mesh_operate", security.admin_requests_per_minute),
        )
        out = await mesh_call(
            request, identity, lambda: mesh().monitor(identity.organization_id, incident_id), SecurityEventType.MESH_MONITORED
        )
        if isinstance(out, JSONResponse):
            return out
        return out.model_dump(mode="json")

    @app.post("/api/v1/mesh/incidents/{incident_id}/close", tags=["mesh"], response_model=None)
    async def mesh_close(
        request: Request,
        incident_id: UUID,
        identity: Principal = Depends(require(Permission.MESH_OPERATE)),  # noqa: B008
    ) -> JSONResponse | dict[str, object]:
        """Human closure of an incident that will not progress; reopens detection for that finding."""
        await limit(
            request,
            f"{identity.organization_id}:{identity.subject}",
            RateLimitPolicy("mesh_operate", security.admin_requests_per_minute),
        )
        out = await mesh_call(
            request, identity, lambda: mesh().close(identity.organization_id, incident_id, identity.subject), SecurityEventType.MESH_CLOSED
        )
        if isinstance(out, JSONResponse):
            return out
        return out.model_dump(mode="json")

    @app.get("/api/v1/mesh/report", tags=["mesh"], response_model=None)
    async def mesh_report(
        request: Request,
        format: str = Query(default="json"),
        identity: Principal = Depends(require(Permission.MESH_READ)),  # noqa: B008
    ) -> Response | dict[str, object]:
        """Cycle report: recommended, approved, executed, reverted and verified, counted separately."""
        if format not in {"json", "pdf"}:
            raise HTTPException(status_code=422, detail="Unsupported report format")
        await limit(
            request,
            f"{identity.organization_id}:{identity.subject}",
            RateLimitPolicy("analysis", security.analysis_requests_per_minute),
        )
        report = await mesh().report(identity.organization_id)
        if format == "pdf":
            return Response(
                content=await asyncio.to_thread(render_mesh_pdf, report),
                media_type="application/pdf",
                headers={"Content-Disposition": 'attachment; filename="mesh-cycle-report.pdf"'},
            )
        return report

    @app.post("/api/v1/mesh/incidents/{incident_id}/reject", tags=["mesh"], response_model=None)
    async def mesh_reject(
        request: Request,
        incident_id: UUID,
        identity: Principal = Depends(require(Permission.MESH_OPERATE)),  # noqa: B008
    ) -> JSONResponse | dict[str, object]:
        await limit(
            request,
            f"{identity.organization_id}:{identity.subject}",
            RateLimitPolicy("mesh_operate", security.admin_requests_per_minute),
        )
        out = await mesh_call(
            request, identity, lambda: mesh().reject(identity.organization_id, incident_id, identity.subject), SecurityEventType.MESH_REJECTED
        )
        if isinstance(out, JSONResponse):
            return out
        return out.model_dump(mode="json")

    @app.post("/api/v1/billing/unit-economics", tags=["billing"])
    async def calculate_unit_economics(
        request: Request,
        scenario: UnitEconomicsScenario,
        identity: Principal = Depends(require(Permission.BILLING_READ)),  # noqa: B008
    ) -> dict[str, object]:
        """An administrator's hypothetical USD scenario. Does not store costs or charge money."""
        await limit(
            request, f"{identity.organization_id}:{identity.subject}",
            RateLimitPolicy("admin", security.admin_requests_per_minute),
        )
        return unit_economics(scenario)

    @app.get("/api/v1/billing/usage", tags=["billing"])
    async def billing_usage(
        request: Request,
        identity: Principal = Depends(require(Permission.BILLING_READ)),  # noqa: B008
    ) -> dict[str, object]:
        """Plan, usage and a non-binding invoice preview for the caller's organization only."""
        if entitlements is None:
            raise ResultNotAvailableError("Billing is not configured")
        await limit(request, f"{identity.organization_id}:{identity.subject}", RateLimitPolicy("admin", security.admin_requests_per_minute))
        await emit(request, SecurityEventType.ADMIN_READ, "succeeded", identity)
        return await entitlements.summary(identity.organization_id)

    @app.get("/api/v1/compliance/report", tags=["compliance"], response_model=None)
    async def compliance_report(
        request: Request,
        framework: str | None = None,
        format: str = "json",
        identity: Principal = Depends(require(Permission.COMPLIANCE_READ)),  # noqa: B008
    ) -> Response | dict[str, object]:
        """Platform control-evidence report (platform operators only); never a certification."""
        if security.platform_organization_id is None or identity.organization_id != security.platform_organization_id:
            # The report describes the platform, not a tenant: a role claim inside any other
            # organization (or no configured platform organization at all) is refused.
            metrics.increment("authorization_denied_total")
            await emit(request, SecurityEventType.AUTHORIZATION_DENIED, "denied", identity)
            raise HTTPException(status_code=403, detail="Authorization is insufficient")
        if compliance_service is None:
            raise ResultNotAvailableError("Compliance reporting is not configured")
        if format not in {"json", "markdown", "pdf"}:
            raise HTTPException(status_code=422, detail="Unsupported report format")
        await limit(request, f"{identity.organization_id}:{identity.subject}", RateLimitPolicy("admin", security.admin_requests_per_minute))
        await emit(request, SecurityEventType.ADMIN_READ, "succeeded", identity)
        try:
            if format == "pdf":
                return Response(
                    content=await asyncio.to_thread(compliance_service.report_pdf, framework),
                    media_type="application/pdf",
                    headers={"Content-Disposition": 'attachment; filename="control-evidence-report.pdf"'},
                )
            return compliance_service.report(framework, as_markdown=format == "markdown")
        except ValueError as exc:
            raise HTTPException(status_code=422, detail="Unknown framework") from exc

    @app.get("/api/v1/security/status", tags=["security"])
    async def security_status(
        request: Request,
        identity: Principal = Depends(require(Permission.SECURITY_ADMIN)),  # noqa: B008
    ) -> dict[str, object]:
        await limit(request, f"{identity.organization_id}:{identity.subject}", RateLimitPolicy("admin", security.admin_requests_per_minute))
        await emit(request, SecurityEventType.ADMIN_READ, "succeeded", identity)
        return {
            "environment": security.environment.value,
            "authentication_provider": security.authentication_provider.value,
            "mfa_required_for_sensitive_actions": security.mfa_required_for_sensitive_actions,
            "rate_limiting": "enabled" if security.rate_limit_enabled else "disabled",
            "audit_logging": "configured" if not isinstance(audit, NullSecurityAuditSink) else "not_configured",
            "cors_origins_configured": len(security.cors_allowed_origins),
            "recent_events": [event.model_dump(mode="json") for event in await audit.recent(limit=20, organization_id=identity.organization_id)],
            # Counters are process-global (all tenants): only the platform organization may read them.
            **(
                {"metrics": metrics.snapshot()}
                if security.platform_organization_id is not None
                and identity.organization_id == security.platform_organization_id
                else {}
            ),
        }

    return app
