"""Fail-closed production API composition using only injected deployment adapters."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from uuid import uuid4

from fastapi import FastAPI

from art_sim.api.app import create_app
from art_sim.api.services import (
    ApprovalService,
    CancellationService,
    ComplianceService,
    ExposureService,
    ScenarioCatalog,
    SimulationResultService,
    SimulationReviewService,
    SimulationService,
)
from art_sim.automation.service import AutomationService
from art_sim.billing import EntitlementService
from art_sim.billing.reconciliation import BillingService
from art_sim.control_plane import ControlPlaneService
from art_sim.detection import DetectionService
from art_sim.domain.exceptions import ConfigurationError
from art_sim.intel.attack_catalog import FileAttackSource
from art_sim.inventory import InventoryService
from art_sim.mesh.service import MeshService
from art_sim.observability.sink import (
    ExternalOperationalTelemetrySink,
    TelemetryCapability,
)
from art_sim.platform.config import OperationalSettings, RuntimeEnvironment
from art_sim.platform.health import HealthService
from art_sim.platform.ports import OperationalStoreCapability, ServerOperationalStore
from art_sim.platform.production_config import ProductionDependencySettings
from art_sim.security.audit import (
    AuditDurability,
    DurableSecurityAuditSink,
    SecurityAuditEvent,
    SecurityEventType,
)
from art_sim.security.config import AuthenticationProviderKind, SecuritySettings
from art_sim.security.identity import IdentityProvider, IdentityProviderCapability
from art_sim.security.providers.oidc import OidcSettings
from art_sim.security.rate_limit import DistributedRateLimiter, RateLimiterScope
from art_sim.security.revocation import RevocationScope, TokenRevocationStore
from art_sim.security.secrets import (
    ExternalSecretProvider,
    SecretProviderCapability,
)
from art_sim.security.sessions import RevokingSession
from art_sim.worker.fixtures import shadow_scenario_catalog
from art_sim.worker.ports import DispatcherScope, DistributedSimulationDispatcher


def revocation_ttl_seconds(settings: OidcSettings) -> int:
    """A revoked token must stay denied for its whole validity: PyJWT leeway accepts iat up to
    ``skew`` in the future and exp up to ``skew`` in the past, so a token lives lifetime + 2*skew."""
    return settings.max_token_lifetime_seconds + 2 * settings.clock_skew_seconds


def create_production_app(
    *,
    authenticator: IdentityProvider | None,
    rate_limiter: DistributedRateLimiter | None,
    security_audit: DurableSecurityAuditSink | None,
    secret_provider: ExternalSecretProvider | None,
    store: ServerOperationalStore | None,
    dispatcher: DistributedSimulationDispatcher | None,
    telemetry: ExternalOperationalTelemetrySink | None = None,
    token_revocations: TokenRevocationStore | None = None,
    security_settings: SecuritySettings,
    operational_settings: OperationalSettings,
    dependency_settings: ProductionDependencySettings | None = None,
    scenario_ids: tuple[str, ...],
    inventory_service: InventoryService | None = None,
    inventory_health: Callable[[], Awaitable[None]] | None = None,
    mesh_service: MeshService | None = None,
    attack_source: FileAttackSource | None = None,
    mesh_health: Callable[[], Awaitable[None]] | None = None,
    entitlements: EntitlementService | None = None,
    entitlements_health: Callable[[], Awaitable[None]] | None = None,
    compliance_service: ComplianceService | None = None,
    detection_service: DetectionService | None = None,
    detection_health: Callable[[], Awaitable[None]] | None = None,
    control_plane: ControlPlaneService | None = None,
    control_plane_health: Callable[[], Awaitable[None]] | None = None,
    billing_service: BillingService | None = None,
    automation_service: AutomationService | None = None,
) -> FastAPI:
    """Compose production from explicit real adapters and validate them before serving.

    This root does not construct Redis, SIEM, cloud secret-manager, OIDC, or persistence
    clients. Deployments own those adapters and their lifecycle.

    Raises:
        ConfigurationError: If the profile or any mandatory dependency is unsuitable.
    """
    if security_settings.environment is not RuntimeEnvironment.PRODUCTION:
        raise ConfigurationError("Production composition requires the production profile")
    if operational_settings.environment is not RuntimeEnvironment.PRODUCTION:
        raise ConfigurationError("Operational settings must use the production profile")
    if dependency_settings is None:
        raise ConfigurationError("Production dependency configuration is required")
    if (
        dependency_settings.secrets.approval_hmac_secret_name
        != operational_settings.approval_secret_name
    ):
        raise ConfigurationError("Approval secret reference does not match production settings")
    if security_settings.authentication_provider is not AuthenticationProviderKind.OIDC:
        raise ConfigurationError("Production composition requires OIDC authentication")
    if (
        authenticator is None
        or getattr(authenticator, "deployment_capability", None)
        is not IdentityProviderCapability.OIDC_VERIFIED
    ):
        raise ConfigurationError("Production requires an OIDC authenticator")
    authenticator_settings = getattr(authenticator, "settings", None)
    if not isinstance(authenticator_settings, OidcSettings):
        raise ConfigurationError("Production OIDC authenticator has no validated settings")
    if authenticator_settings != security_settings.oidc:
        raise ConfigurationError("OIDC authenticator does not match production security settings")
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
        secret_provider is None
        or getattr(secret_provider, "deployment_capability", None)
        is not SecretProviderCapability.EXTERNAL
    ):
        raise ConfigurationError("Production requires an external secret provider")
    if (
        store is None
        or getattr(store, "deployment_capability", None)
        is not OperationalStoreCapability.SERVER_GRADE
    ):
        raise ConfigurationError("Production requires a server-grade operational store")
    if (
        dispatcher is None
        or getattr(dispatcher, "deployment_scope", None) is not DispatcherScope.DISTRIBUTED
    ):
        raise ConfigurationError("Production requires a distributed simulation dispatcher")
    if (
        telemetry is None
        or getattr(telemetry, "deployment_capability", None)
        is not TelemetryCapability.EXTERNAL
    ):
        raise ConfigurationError("Production requires external operational telemetry")
    if (
        token_revocations is None
        or getattr(token_revocations, "scope", None) is not RevocationScope.DISTRIBUTED
    ):
        raise ConfigurationError("Production requires a shared token revocation store")
    if inventory_service is not None and not inventory_service.durable:
        raise ConfigurationError("Production requires a durable inventory store")
    if mesh_service is not None and not mesh_service.durable:
        raise ConfigurationError("Production requires a durable mesh store")
    if detection_service is not None and not detection_service.durable:
        raise ConfigurationError("Production requires durable security evidence storage")
    if entitlements is not None and not entitlements.ledger_durable:
        raise ConfigurationError("Production metering requires a durable usage ledger")
    revocation_ttl = revocation_ttl_seconds(authenticator_settings)

    async def secret_ready() -> None:
        await secret_provider.health_check()
        value = await operational_settings.approval_secret_async(secret_provider)
        del value

    readiness = HealthService(
        {
            "database": store.health_check,
            "broker": dispatcher.health_check,
            "secret_provider": secret_ready,
            "identity_provider": authenticator.health_check,
            "rate_limiter": rate_limiter.health_check,
            "audit": security_audit.health_check,
            "token_revocation": token_revocations.health_check,
            "telemetry": telemetry.health_check,
            **({"inventory": inventory_health} if inventory_health is not None else {}),
            **({"mesh": mesh_health} if mesh_health is not None else {}),
            **({"detection": detection_health} if detection_health is not None else {}),
            **({"billing_ledger": entitlements_health} if entitlements_health is not None else {}),
            **({"administration": control_plane_health} if control_plane_health is not None else {}),
            **({"billing_reconciliation": billing_service.store.health_check} if billing_service is not None else {}),
            **({"automation": automation_service.health_check} if automation_service is not None else {}),
        },
        optional=frozenset({"telemetry"}),
    )

    async def audit_startup_failure() -> None:
        """Attempt safe evidence without replacing the original startup failure."""
        try:
            await security_audit.append(
                SecurityAuditEvent(
                    event_type=SecurityEventType.SECURITY_CONFIGURATION_FAILURE,
                    request_id=f"startup-{uuid4()}",
                    source="startup",
                    result="failed",
                )
            )
        except Exception:  # noqa: BLE001 - unavailable audit cannot allow startup
            return

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        try:
            approval_secret = await operational_settings.approval_secret_async(secret_provider)
            del approval_secret
            await store.initialize()
        except Exception:
            await audit_startup_failure()
            raise
        try:
            yield
        finally:
            await asyncio.gather(
                dispatcher.close(),
                telemetry.close(),
                security_audit.close(),
                rate_limiter.close(),
                token_revocations.close(),
                authenticator.close(),
                secret_provider.close(),
                store.close(),
                return_exceptions=True,
            )

    return create_app(
        SimulationService(
            store,
            ScenarioCatalog(scenario_ids),
            operational_settings.workflow_version,
            dispatcher,
        ),
        ApprovalService(store, dispatcher),
        readiness,
        authenticator,
        lifespan,
        security_settings=security_settings,
        rate_limiter=rate_limiter,
        security_audit=security_audit,
        session_lifecycle=RevokingSession(token_revocations, revocation_ttl),
        token_revocations=token_revocations,
        result_service=SimulationResultService(store),
        review_service=SimulationReviewService(store),
        cancellation_service=CancellationService(store, dispatcher),
        exposure_service=ExposureService(shadow_scenario_catalog()),
        inventory_service=inventory_service,
        mesh_service=mesh_service,
        detection_service=detection_service,
        control_plane=control_plane,
        billing_service=billing_service,
        automation_service=automation_service,
        attack_source=attack_source,
        entitlements=entitlements,
        compliance_service=compliance_service,
        max_request_bytes=dependency_settings.max_request_bytes,
    )
