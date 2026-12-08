"""Production composition root: wire the real adapters from the environment.

Builds every concrete production adapter (OIDC, PostgreSQL store, Redis Streams broker,
Redis rate limiter, OTLP telemetry, durable audit, mounted secrets) from environment
configuration and hands them to ``create_production_app``, which enforces the fail-closed
capability contract. Importing or calling this requires the ``redis``, ``postgres`` and
``telemetry`` extras.

This is the entrypoint the container runs in production (via ``art_sim.api.serve``); the
development ``art_sim.api.main`` composition is never used outside development.
"""

from __future__ import annotations

import os
from pathlib import Path

from fastapi import FastAPI

from art_sim.adapters.jsonl_audit_sink import JsonlDurableSecurityAuditSink
from art_sim.adapters.otlp_telemetry import OtlpTelemetrySink
from art_sim.adapters.postgres_automation import PostgresAutomationStore
from art_sim.adapters.postgres_billing import PostgresBillingStore
from art_sim.adapters.postgres_control_plane import PostgresControlPlaneStore
from art_sim.adapters.postgres_detection import PostgresDetectionStore
from art_sim.adapters.postgres_inventory import PostgresInventoryStore
from art_sim.adapters.postgres_mesh import PostgresMeshStore
from art_sim.adapters.postgres_store import PostgresOperationalStore, create_coordinator_pool
from art_sim.adapters.postgres_usage_ledger import PostgresUsageLedger
from art_sim.adapters.redis_rate_limiter import RedisRateLimiter
from art_sim.adapters.redis_streams_broker import RedisStreamsBrokerTransport, RedisStreamsSettings
from art_sim.adapters.redis_token_revocation import RedisTokenRevocationStore
from art_sim.adapters.secret_provider_factory import secret_provider_from_environment
from art_sim.api.production import create_production_app
from art_sim.api.saas_composition import build_automation, stripe_mode
from art_sim.api.services import (
    ScenarioCatalog,
    SimulationService,
    compliance_service_from_environment,
)
from art_sim.billing import EntitlementService, SubscriptionRegistry, billing_files_from_environment
from art_sim.billing.reconciliation import BillingService, strict_json
from art_sim.billing.stripe_provider import StripeBillingProvider
from art_sim.control_plane import ControlPlaneService
from art_sim.detection import DetectionService
from art_sim.domain.exceptions import ConfigurationError
from art_sim.intel.attack_catalog import attack_source_from_environment
from art_sim.inventory import InventoryService, intel_source_from_environment
from art_sim.mesh.service import MeshService
from art_sim.platform.config import (
    OperationalSettings,
    RuntimeEnvironment,
    approval_ttl_from_environment,
)
from art_sim.platform.production_config import DurableAuditProvider, ProductionDependencySettings
from art_sim.security.config import SecuritySettings
from art_sim.security.providers.oidc import OidcIdentityProvider
from art_sim.worker.dispatcher import BrokerSimulationDispatcher
from art_sim.worker.fixtures import shadow_scenario_catalog

# A production review window is always bounded; 24 h unless the operator sets another value.
DEFAULT_PRODUCTION_APPROVAL_TTL_SECONDS = 86_400


def _required_env(name: str) -> str:
    value = os.getenv(name)
    if not value:
        raise ConfigurationError(f"Required environment variable {name!r} is not set")
    return value


def _require_honoured_providers(settings: ProductionDependencySettings) -> None:
    """Refuse an audit provider this composition does not build, instead of silently substituting one."""
    if settings.audit_provider is not DurableAuditProvider.JSONL_FILE:
        raise ConfigurationError("ART_AUDIT_PROVIDER: production composition only supports 'jsonl_file'")


async def build_production_app() -> FastAPI:
    """Compose the fail-closed production API from real, environment-configured adapters."""
    security_settings = SecuritySettings.from_environment(RuntimeEnvironment.PRODUCTION)
    if security_settings.oidc is None:  # pragma: no cover - from_environment already enforces this
        raise ConfigurationError("Production composition requires OIDC configuration")
    dependency_settings = ProductionDependencySettings.from_environment()
    _require_honoured_providers(dependency_settings)
    operational_settings = OperationalSettings(
        environment=RuntimeEnvironment.PRODUCTION,
        approval_secret_name=dependency_settings.secrets.approval_hmac_secret_name,
    )

    secret_provider = secret_provider_from_environment(dependency_settings.secrets.provider.value)
    database_dsn = (
        await secret_provider.get_secret(dependency_settings.secrets.database_secret_name)
    ).get_secret_value()
    broker_url = (
        await secret_provider.get_secret(dependency_settings.secrets.broker_secret_name)
    ).get_secret_value()

    pool = await create_coordinator_pool(
        database_dsn,
        min_size=dependency_settings.database.pool_min_size,
        max_size=dependency_settings.database.pool_max_size,
    )
    store = PostgresOperationalStore(
        pool, approval_ttl=approval_ttl_from_environment(DEFAULT_PRODUCTION_APPROVAL_TTL_SECONDS)
    )

    transport = RedisStreamsBrokerTransport.from_url(
        broker_url,
        RedisStreamsSettings(
            # Environments sharing one Redis must not consume each other's jobs.
            key_prefix=dependency_settings.broker.queue_name,
            visibility_timeout_seconds=dependency_settings.broker.visibility_timeout_seconds,
        ),
    )
    dispatcher = BrokerSimulationDispatcher(store, transport)
    rate_limiter = RedisRateLimiter.from_url(_required_env("ART_RATE_LIMIT_ENDPOINT"))
    # Revoked tokens share the limiter's Redis (distinct key prefix): one dependency, visible to every replica.
    token_revocations = RedisTokenRevocationStore.from_url(_required_env("ART_RATE_LIMIT_ENDPOINT"))
    telemetry = OtlpTelemetrySink.from_endpoint(
        _required_env("ART_OTLP_ENDPOINT"),
        # Optional: the collector's own health endpoint (e.g. the `health_check` extension,
        # http://collector:13133). Without it, readiness opens a TCP connection to the endpoint.
        health_url=os.getenv("ART_OTLP_HEALTH_URL") or None,
    )
    audit = JsonlDurableSecurityAuditSink(
        Path(os.getenv("ART_AUDIT_PATH", "/app/var/audit/security.jsonl")),
        dependency_settings.audit_retention,
    )
    authenticator = OidcIdentityProvider(security_settings.oidc)
    scenario_ids = tuple(scenario.scenario_id for scenario in shadow_scenario_catalog())

    detection_store = PostgresDetectionStore(pool)
    inventory_store = PostgresInventoryStore(pool, borrowed_connection=detection_store.connection_for_inventory)
    # Durable incidents + audit. No production connector exists yet, so the factory yields nothing: the
    # API serves persisted incidents read-only and answers 409 MESH_NOT_CONFIGURED to any scan/decision.
    mesh_store = PostgresMeshStore(pool)
    attack_source = attack_source_from_environment()
    # Metering is optional: both billing files or neither. With them, usage is recorded in the durable,
    # cap-safe PostgreSQL ledger (a process-local ledger would let every replica overshoot a quota).
    billing = billing_files_from_environment()
    billing_service = None
    mode = stripe_mode()
    if mode != "off":
        if billing is None:
            raise ConfigurationError("Stripe reconciliation requires operator billing plans")
        key = (await secret_provider.get_secret(_required_env("ART_STRIPE_API_KEY_SECRET_NAME"))).get_secret_value()
        webhook = (await secret_provider.get_secret(_required_env("ART_STRIPE_WEBHOOK_SECRET_NAME"))).get_secret_value()
        configured_prices = strict_json(_required_env("ART_STRIPE_PRICE_PLAN_MAP").encode())
        if not all(isinstance(value, str) for value in configured_prices.values()):
            raise ConfigurationError("Stripe price mapping must contain plan identifiers")
        price_plans = {key: str(value) for key, value in configured_prices.items()}
        billing_service = BillingService(PostgresBillingStore(pool), StripeBillingProvider(key, livemode=mode == "live"),
            billing[0], webhook, price_plans=price_plans, livemode=mode == "live")
    usage_ledger = PostgresUsageLedger(pool) if billing is not None else None
    entitlements = (
        EntitlementService(billing[0], SubscriptionRegistry(billing[1]), usage_ledger,
            subscription_loader=billing_service.subscription_loader if billing_service is not None else None)
        if billing is not None and usage_ledger is not None
        else None
    )
    control_store = PostgresControlPlaneStore(pool)
    control_plane = ControlPlaneService(control_store)
    detection = DetectionService(detection_store, inventory_store)
    automation = build_automation(PostgresAutomationStore(pool),
        SimulationService(store, ScenarioCatalog(scenario_ids), dispatcher=dispatcher), scenario_ids,
        entitlements, detection, control_plane)
    return create_production_app(
        authenticator=authenticator,
        rate_limiter=rate_limiter,
        token_revocations=token_revocations,
        security_audit=audit,
        secret_provider=secret_provider,
        store=store,
        dispatcher=dispatcher,
        telemetry=telemetry,
        security_settings=security_settings,
        operational_settings=operational_settings,
        dependency_settings=dependency_settings,
        scenario_ids=scenario_ids,
        inventory_service=InventoryService(inventory_store, intel_source_from_environment(), entitlements),
        inventory_health=inventory_store.health_check,
        detection_service=detection,
        detection_health=detection_store.health_check,
        attack_source=attack_source,
        mesh_service=MeshService(mesh_store, lambda _org: None, "none (no connector configured)", attack_source),
        mesh_health=mesh_store.health_check,
        entitlements=entitlements,
        control_plane=control_plane,
        control_plane_health=control_store.health_check,
        billing_service=billing_service,
        automation_service=automation,
        entitlements_health=usage_ledger.health_check if usage_ledger is not None else None,
        # No checkout fallback in production: the image ships no docs/tests to inspect.
        compliance_service=compliance_service_from_environment(),
    )
