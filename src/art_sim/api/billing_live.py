"""Opt-in tenant billing routes and a signature-authenticated provider endpoint."""
from __future__ import annotations

import hashlib
from collections.abc import Awaitable, Callable

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from art_sim.api.operations import Error, Record, Require, Throttle
from art_sim.billing.reconciliation import (
    MAX_EVENT_BYTES,
    BillingConflict,
    BillingInvalid,
    BillingService,
    BillingUnavailable,
    BindingChange,
    ReconcileRequest,
)
from art_sim.security.audit import SecurityEventType
from art_sim.security.identity import Principal
from art_sim.security.permissions import Permission
from art_sim.security.rate_limit import RateLimitPolicy


def install_billing_routes(
    app: FastAPI, service: BillingService | None, *, require: Require, throttle: Throttle,
    record: Record, error: Error, audit_ready: Callable[[], Awaitable[None]], committed: Record,
    mfa_required: bool = False,
    provider_committed: Callable[[Request, str, str], Awaitable[None]] | None = None,
) -> None:
    def configured() -> BillingService:
        if service is None:
            raise HTTPException(status_code=409, detail="BILLING_NOT_CONFIGURED")
        return service

    @app.exception_handler(BillingInvalid)
    async def invalid(request: Request, _: BillingInvalid) -> JSONResponse:
        return error(request, 400, "BILLING_INVALID", "Billing request or webhook authentication is invalid")

    @app.exception_handler(BillingConflict)
    async def conflict(request: Request, _: BillingConflict) -> JSONResponse:
        return error(request, 409, "BILLING_CONFLICT", "Billing state conflicts with retained data; reload before retrying")

    @app.exception_handler(BillingUnavailable)
    async def unavailable(request: Request, _: BillingUnavailable) -> JSONResponse:
        response = error(request, 503, "BILLING_UNAVAILABLE", "Billing verification is temporarily unavailable; access remains denied")
        response.headers["Retry-After"] = "30"
        return response

    async def mutation(request: Request, identity: Principal) -> None:
        await throttle(request, identity.organization_id, RateLimitPolicy("billing_admin", 20))
        if mfa_required and not identity.authentication.mfa_satisfied:
            raise HTTPException(status_code=403, detail="MFA_REQUIRED")
        await audit_ready()

    @app.get("/api/v1/billing/state", tags=["billing"])
    async def state(request: Request, identity: Principal = Depends(require(Permission.BILLING_READ))) -> dict[str, object]:  # noqa: B008
        await throttle(request, identity.organization_id, RateLimitPolicy("billing_read", 60))
        await record(request, SecurityEventType.ADMIN_READ, "succeeded", identity)
        return await configured().state(identity.organization_id)

    @app.post("/api/v1/billing/binding", tags=["billing"])
    async def binding(request: Request, change: BindingChange,
                      identity: Principal = Depends(require(Permission.SECURITY_ADMIN))) -> dict[str, object]:  # noqa: B008
        await mutation(request, identity)
        result = await configured().bind(identity.organization_id, change)
        await committed(request, SecurityEventType.BILLING_CHANGED, "succeeded", identity)
        return result

    @app.post("/api/v1/billing/reconcile", tags=["billing"])
    async def reconcile(request: Request, change: ReconcileRequest,
                        identity: Principal = Depends(require(Permission.SECURITY_ADMIN))) -> dict[str, object]:  # noqa: B008
        await mutation(request, identity)
        try:
            result = await configured().reconcile(identity.organization_id, change)
        except BillingUnavailable:
            await committed(request, SecurityEventType.BILLING_CHANGED, "failed", identity)
            raise
        await committed(request, SecurityEventType.BILLING_CHANGED, "succeeded", identity)
        return result

    @app.post("/api/v1/billing/stripe/webhook/{organization_id}", tags=["billing"])
    async def webhook(request: Request, organization_id: str) -> dict[str, object]:
        if service is None:
            raise HTTPException(status_code=404, detail="NOT_FOUND")
        service._organization(organization_id)
        peer = request.client.host if request.client else "unavailable"
        key = hashlib.sha256((organization_id + ":" + peer).encode()).hexdigest()
        await throttle(request, "billing-hook:" + key, RateLimitPolicy("billing_webhook", 120))
        # The app's global body budget also bounds this read. Only valid signed events
        # enter storage; the URL's tenant alone cannot select another customer binding.
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > MAX_EVENT_BYTES:
                raise BillingInvalid("Billing request exceeded its body budget")
            body.extend(chunk)
        raw = bytes(body)
        signature = request.headers.get("Stripe-Signature", "")
        service.authenticate(raw, signature)
        await audit_ready()
        try:
            result = await service.webhook(organization_id, raw, signature)
        except BillingUnavailable:
            if provider_committed is not None:
                await provider_committed(request, organization_id, "suspended")
            raise
        if provider_committed is not None:
            await provider_committed(request, organization_id, "succeeded")
        return result
