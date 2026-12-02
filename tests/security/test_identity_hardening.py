"""Phase 10.2 regressions for trusted MFA and fail-closed production composition."""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, ClassVar, cast
from uuid import UUID, uuid4

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI
from fastapi.testclient import TestClient
from jwt.algorithms import RSAAlgorithm
from pydantic import SecretStr

from art_sim.api.app import create_app
from art_sim.api.production import create_production_app
from art_sim.api.services import ApprovalService, ScenarioCatalog, SimulationService
from art_sim.domain.exceptions import AuthenticationError, ConfigurationError
from art_sim.observability.sink import (
    MetricEvent,
    TelemetryCapability,
)
from art_sim.platform.config import OperationalSettings, RuntimeEnvironment
from art_sim.platform.database import ServerDatabaseSettings
from art_sim.platform.health import HealthService
from art_sim.platform.ports import OperationalStoreCapability
from art_sim.platform.production_config import (
    DataRetentionSettings,
    DistributedRateLimitProvider,
    DurableAuditProvider,
    ProductionDependencySettings,
    TelemetryProvider,
)
from art_sim.platform.sqlite import SqliteOperationalStore
from art_sim.security.audit import (
    AuditDurability,
    AuditRetentionPolicy,
    InMemorySecurityAuditSink,
    SecurityAuditEvent,
    SecurityEventType,
)
from art_sim.security.config import AuthenticationProviderKind, SecuritySettings
from art_sim.security.providers.development import DevelopmentHeaderAuthenticator
from art_sim.security.providers.oidc import OidcIdentityProvider, OidcSettings
from art_sim.security.rate_limit import (
    InMemoryRateLimiter,
    RateLimitDecision,
    RateLimiterScope,
    RateLimitPolicy,
)
from art_sim.security.revocation import InMemoryTokenRevocationStore, RevocationScope
from art_sim.security.secrets import (
    EnvironmentSecretProvider,
    SecretManagerProvider,
    SecretManagerSettings,
    SecretProviderCapability,
)
from art_sim.worker.broker import BrokerProvider, BrokerSettings
from art_sim.worker.jobs import CancellationReceipt, DispatchReceipt
from art_sim.worker.ports import DispatcherScope


async def _healthy() -> None:
    """Provide a deterministic readiness probe."""


class _Issuer:
    """Local cryptographic issuer fixture; it does not emulate a remote IdP."""

    def __init__(self) -> None:
        self.issuer = "https://identity.example.com"
        self.audience = "art-sim"
        self.private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.kid = "key-one"
        self.jwks = {"keys": [self._public_jwk(self.private_key, self.kid)]}
        self.jwks_requests = 0

    @staticmethod
    def _public_jwk(key: rsa.RSAPrivateKey, kid: str) -> dict[str, Any]:
        value = cast(dict[str, Any], json.loads(RSAAlgorithm.to_jwk(key.public_key())))
        value["kid"] = kid
        value["use"] = "sig"
        value["alg"] = "RS256"
        return value

    def settings(self, *, mfa: bool = True) -> OidcSettings:
        """Return the exact public resource-server contract used by this issuer."""
        return OidcSettings(
            issuer=self.issuer,
            audience=self.audience,
            jwks_url=f"{self.issuer}/.well-known/jwks.json",
            mfa_claim="amr" if mfa else None,
            mfa_values=frozenset({"mfa"}) if mfa else frozenset(),
        )

    def token(
        self,
        *,
        roles: tuple[str, ...] = ("operator",),
        mfa_value: object = ("pwd", "mfa"),
        overrides: dict[str, Any] | None = None,
        key: rsa.RSAPrivateKey | None = None,
        kid: str | None = None,
        algorithm: str = "RS256",
    ) -> str:
        """Sign a bounded fixture token, optionally omitting the configured MFA claim."""
        now = datetime.now(UTC)
        claims: dict[str, Any] = {
            "iss": self.issuer,
            "aud": self.audience,
            "sub": "oidc-user",
            "iat": now,
            "nbf": now - timedelta(seconds=1),
            "exp": now + timedelta(minutes=5),
            "roles": list(roles),
            "org_id": "org-alpha",
        }
        if mfa_value is not None:
            claims["amr"] = mfa_value
        claims.update(overrides or {})
        return jwt.encode(
            claims,
            key or self.private_key,
            algorithm=algorithm,
            headers={"kid": kid or self.kid},
        )

    def provider(self, settings: OidcSettings | None = None) -> OidcIdentityProvider:
        """Build the real verifier over a deterministic JWKS transport."""

        async def handler(_: httpx.Request) -> httpx.Response:
            self.jwks_requests += 1
            return httpx.Response(200, json=self.jwks)

        return OidcIdentityProvider(
            settings or self.settings(),
            httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        )


async def _oidc_client(
    tmp_path: Path,
    issuer: _Issuer,
) -> tuple[TestClient, SqliteOperationalStore, InMemorySecurityAuditSink]:
    store = SqliteOperationalStore(tmp_path / "oidc-security.sqlite3")
    await store.initialize()
    audit = InMemorySecurityAuditSink()
    settings = SecuritySettings(
        environment=RuntimeEnvironment.STAGING,
        authentication_provider=AuthenticationProviderKind.OIDC,
        oidc=issuer.settings(),
        mfa_required_for_sensitive_actions=True,
    )
    app = create_app(
        SimulationService(store, ScenarioCatalog(("shadow-demo",))),
        ApprovalService(store),
        HealthService({"store": _healthy}),
        issuer.provider(settings.oidc),
        security_settings=settings,
        rate_limiter=InMemoryRateLimiter(),
        security_audit=audit,
    )
    return TestClient(app), store, audit


async def _waiting_run(
    client: TestClient,
    store: SqliteOperationalStore,
    token: str,
) -> UUID:
    created = client.post(
        "/api/v1/simulations",
        headers={"Authorization": f"Bearer {token}"},
        json={"scenario_id": "shadow-demo"},
    )
    assert created.status_code == 202
    run_id = UUID(created.json()["run_id"])
    claim = await store.acquire_execution(run_id, "security-test", UUID(int=1))
    assert claim is not None
    await store.mark_waiting_approval(run_id, "security-test", claim.fencing_token)
    return run_id


async def test_approval_with_required_verified_mfa_is_allowed(tmp_path: Path) -> None:
    issuer = _Issuer()
    client, store, _ = await _oidc_client(tmp_path, issuer)
    token = issuer.token()
    run_id = await _waiting_run(client, store, token)
    response = client.post(
        f"/api/v1/simulations/{run_id}/approval",
        headers={"Authorization": f"Bearer {token}"},
        json={"decision": "approved", "reason": "Reviewed simulated countermeasure evidence."},
    )
    assert response.status_code == 200


async def test_approval_with_required_missing_mfa_is_denied(tmp_path: Path) -> None:
    issuer = _Issuer()
    client, store, audit = await _oidc_client(tmp_path, issuer)
    token = issuer.token(mfa_value=None)
    run_id = await _waiting_run(client, store, token)
    response = client.post(
        f"/api/v1/simulations/{run_id}/approval",
        headers={"Authorization": f"Bearer {token}"},
        json={"decision": "approved", "reason": "Reviewed simulated countermeasure evidence."},
    )
    assert response.status_code == 403
    assert SecurityEventType.MFA_FAILURE in {event.event_type for event in await audit.recent()}


async def test_mesh_approval_with_required_missing_mfa_is_denied(tmp_path: Path) -> None:
    issuer = _Issuer()
    client, _, audit = await _oidc_client(tmp_path, issuer)
    response = client.post(
        f"/api/v1/mesh/incidents/{UUID(int=7)}/approve",
        headers={"Authorization": f"Bearer {issuer.token(mfa_value=None)}"},
        json={"artifact_sha256": "a" * 64},
    )
    assert response.status_code == 403
    assert SecurityEventType.MFA_FAILURE in {event.event_type for event in await audit.recent()}


async def test_approval_with_required_invalid_mfa_is_denied(tmp_path: Path) -> None:
    issuer = _Issuer()
    client, store, _ = await _oidc_client(tmp_path, issuer)
    token = issuer.token(mfa_value=("pwd", "untrusted-value"))
    run_id = await _waiting_run(client, store, token)
    response = client.post(
        f"/api/v1/simulations/{run_id}/approval",
        headers={"Authorization": f"Bearer {token}"},
        json={"decision": "approved", "reason": "Reviewed simulated countermeasure evidence."},
    )
    assert response.status_code == 403


async def test_arbitrary_header_cannot_activate_mfa(tmp_path: Path) -> None:
    issuer = _Issuer()
    client, store, _ = await _oidc_client(tmp_path, issuer)
    token = issuer.token(mfa_value=None)
    run_id = await _waiting_run(client, store, token)
    response = client.post(
        f"/api/v1/simulations/{run_id}/approval",
        headers={"Authorization": f"Bearer {token}", "X-MFA-Verified": "true"},
        json={"decision": "approved", "reason": "Reviewed simulated countermeasure evidence."},
    )
    assert response.status_code == 403


async def test_request_body_cannot_activate_mfa(tmp_path: Path) -> None:
    issuer = _Issuer()
    client, store, _ = await _oidc_client(tmp_path, issuer)
    token = issuer.token(mfa_value=None)
    run_id = await _waiting_run(client, store, token)
    response = client.post(
        f"/api/v1/simulations/{run_id}/approval",
        headers={"Authorization": f"Bearer {token}"},
        json={"decision": "approved", "reason": "Reviewed simulated countermeasure evidence.", "mfa_satisfied": True},
    )
    assert response.status_code == 422


async def test_viewer_cannot_approve_even_with_verified_mfa(tmp_path: Path) -> None:
    issuer = _Issuer()
    client, store, _ = await _oidc_client(tmp_path, issuer)
    operator = issuer.token()
    viewer = issuer.token(roles=("viewer",))
    run_id = await _waiting_run(client, store, operator)
    response = client.post(
        f"/api/v1/simulations/{run_id}/approval",
        headers={"Authorization": f"Bearer {viewer}"},
        json={"decision": "approved", "reason": "Reviewed simulated countermeasure evidence."},
    )
    assert response.status_code == 403


async def test_valid_oidc_jwt_is_accepted_by_api(tmp_path: Path) -> None:
    issuer = _Issuer()
    client, _, _ = await _oidc_client(tmp_path, issuer)
    response = client.get(
        "/api/v1/identity",
        headers={"Authorization": f"Bearer {issuer.token()}"},
    )
    assert response.status_code == 200


@pytest.mark.parametrize(
    "make_overrides",
    [
        # Built lazily: evaluating `datetime.now()` at collection time made the "not yet valid"
        # token valid again once a long suite had run for more than its 5-minute offset.
        lambda: {"exp": datetime.now(UTC) - timedelta(minutes=5)},
        lambda: {"iss": "https://attacker.example.com"},
        lambda: {"aud": "another-api"},
        lambda: {"nbf": datetime.now(UTC) + timedelta(minutes=5)},
    ],
    ids=("expired", "wrong-issuer", "wrong-audience", "not-yet-valid"),
)
async def test_invalid_oidc_claims_receive_401(
    tmp_path: Path,
    make_overrides: Callable[[], dict[str, Any]],
) -> None:
    overrides = make_overrides()
    issuer = _Issuer()
    client, _, _ = await _oidc_client(tmp_path, issuer)
    response = client.get(
        "/api/v1/identity",
        headers={"Authorization": f"Bearer {issuer.token(overrides=overrides)}"},
    )
    assert response.status_code == 401


async def test_prohibited_oidc_algorithm_receives_401(tmp_path: Path) -> None:
    issuer = _Issuer()
    client, _, _ = await _oidc_client(tmp_path, issuer)
    response = client.get(
        "/api/v1/identity",
        headers={"Authorization": f"Bearer {issuer.token(algorithm='RS384')}"},
    )
    assert response.status_code == 401


async def test_unknown_oidc_kid_receives_401(tmp_path: Path) -> None:
    issuer = _Issuer()
    client, _, _ = await _oidc_client(tmp_path, issuer)
    response = client.get(
        "/api/v1/identity",
        headers={"Authorization": f"Bearer {issuer.token(kid='unknown')}"},
    )
    assert response.status_code == 401


async def test_jwks_rotation_refreshes_and_accepts_new_key(monkeypatch: pytest.MonkeyPatch) -> None:
    now = [1_000.0]
    monkeypatch.setattr("art_sim.security.providers.oidc.monotonic", lambda: now[0])
    issuer = _Issuer()
    provider = issuer.provider()
    first = await provider.validate_token(issuer.token())
    assert first.subject == "oidc-user"

    rotated_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rotated_kid = "key-two"
    issuer.jwks = {"keys": [issuer._public_jwk(rotated_key, rotated_kid)]}
    rotated = issuer.token(key=rotated_key, kid=rotated_kid)
    second = await provider.validate_token(rotated)
    assert second.subject == "oidc-user"
    assert issuer.jwks_requests == 2


async def test_unconfigured_mfa_claim_never_grants_assurance() -> None:
    issuer = _Issuer()
    identity = await issuer.provider(issuer.settings(mfa=False)).validate_token(issuer.token())
    assert not identity.authentication.mfa_satisfied


def test_required_oidc_mfa_without_claim_contract_fails_closed() -> None:
    issuer = _Issuer()
    with pytest.raises(ValueError, match="MFA"):
        SecuritySettings(
            environment=RuntimeEnvironment.PRODUCTION,
            authentication_provider=AuthenticationProviderKind.OIDC,
            oidc=issuer.settings(mfa=False),
            cors_allowed_origins=("https://command.example.com",),
            hsts_enabled=True,
            mfa_required_for_sensitive_actions=True,
        )


class _DistributedLimiter:
    deployment_scope: ClassVar[RateLimiterScope] = RateLimiterScope.DISTRIBUTED

    async def consume(self, key: str, policy: RateLimitPolicy) -> RateLimitDecision:
        del key, policy
        return RateLimitDecision(True)

    async def health_check(self) -> None:
        return None

    async def close(self) -> None:
        return None


class _DistributedDispatcher:
    deployment_scope: ClassVar[DispatcherScope] = DispatcherScope.DISTRIBUTED

    async def dispatch(self, run_id: UUID) -> DispatchReceipt:
        return DispatchReceipt(run_id=run_id, message_id=uuid4(), accepted=True)

    async def cancel(self, run_id: UUID) -> CancellationReceipt:
        return CancellationReceipt(run_id=run_id, accepted=True)

    async def health_check(self) -> None:
        return None

    async def close(self) -> None:
        return None


class _DistributedRevocations(InMemoryTokenRevocationStore):
    scope: ClassVar[RevocationScope] = RevocationScope.DISTRIBUTED


class _ProcessDispatcher:
    deployment_scope: ClassVar[DispatcherScope] = DispatcherScope.PROCESS

    async def dispatch(self, run_id: UUID) -> DispatchReceipt:
        return DispatchReceipt(run_id=run_id, message_id=uuid4(), accepted=True)

    async def cancel(self, run_id: UUID) -> CancellationReceipt:
        return CancellationReceipt(run_id=run_id, accepted=True)


class _DurableAudit:
    durability: ClassVar[AuditDurability] = AuditDurability.DURABLE
    retention_policy = AuditRetentionPolicy(retention_days=365, archive_after_days=90)

    def __init__(self) -> None:
        self.events: list[SecurityAuditEvent] = []

    async def append(self, event: SecurityAuditEvent) -> None:
        self.events.append(event)

    async def recent(
        self, limit: int = 50, *, organization_id: str | None = None
    ) -> tuple[SecurityAuditEvent, ...]:
        events = [e for e in self.events if organization_id in (None, e.organization_id)]
        return tuple(reversed(events[-limit:]))

    async def health_check(self) -> None:
        return None

    async def close(self) -> None:
        return None


class _SecretProvider:
    deployment_capability: ClassVar[SecretProviderCapability] = (
        SecretProviderCapability.EXTERNAL
    )

    async def get_secret(self, name: str) -> SecretStr:
        del name
        return SecretStr("a-secure-test-secret-with-32-bytes-minimum")

    async def health_check(self) -> None:
        return None

    async def reload(self, names: tuple[str, ...]) -> None:
        del names

    async def close(self) -> None:
        return None


class _ShortSecretProvider(_SecretProvider):
    async def get_secret(self, name: str) -> SecretStr:
        del name
        return SecretStr("too-short")


class _ServerStore(SqliteOperationalStore):
    """Test double declaring server semantics; it is not a PostgreSQL adapter."""

    deployment_capability: ClassVar[OperationalStoreCapability] = (
        OperationalStoreCapability.SERVER_GRADE
    )

    async def health_check(self) -> None:
        await self.list_runs(limit=1)

    async def close(self) -> None:
        return None


class _ExternalTelemetry:
    deployment_capability: ClassVar[TelemetryCapability] = TelemetryCapability.EXTERNAL

    async def emit_metric(self, event: MetricEvent) -> None:
        del event

    async def emit_trace(self, event: Any) -> None:
        del event

    async def health_check(self) -> None:
        return None

    async def close(self) -> None:
        return None


def _production_settings(issuer: _Issuer) -> SecuritySettings:
    return SecuritySettings(
        environment=RuntimeEnvironment.PRODUCTION,
        authentication_provider=AuthenticationProviderKind.OIDC,
        oidc=issuer.settings(),
        cors_allowed_origins=("https://command.example.com",),
        hsts_enabled=True,
        mfa_required_for_sensitive_actions=True,
    )


def _operational_settings(tmp_path: Path) -> OperationalSettings:
    return OperationalSettings(
        environment=RuntimeEnvironment.PRODUCTION,
        operational_database=tmp_path / "production.sqlite3",
    )


def _dependency_settings() -> ProductionDependencySettings:
    return ProductionDependencySettings(
        broker=BrokerSettings(
            provider=BrokerProvider.REDIS_STREAMS,
            endpoint="rediss://broker.example.com",
            queue_name="art-sim",
            credential_secret_name="ART_BROKER_CREDENTIAL",
        ),
        database=ServerDatabaseSettings(dsn_secret_name="ART_DATABASE_DSN"),
        secrets=SecretManagerSettings(
            provider=SecretManagerProvider.HASHICORP_VAULT,
            approval_hmac_secret_name="ART_SIM_APPROVAL_SECRET",
            database_secret_name="ART_DATABASE_DSN",
            broker_secret_name="ART_BROKER_CREDENTIAL",
        ),
        audit_provider=DurableAuditProvider.SIEM,
        audit_retention=AuditRetentionPolicy(
            retention_days=365,
            archive_after_days=90,
        ),
        telemetry_provider=TelemetryProvider.OTLP,
        rate_limit_provider=DistributedRateLimitProvider.REDIS,
        retention=DataRetentionSettings(
            simulation_days=90,
            result_artifact_days=90,
            checkpoint_days=30,
            dead_letter_days=30,
            telemetry_days=30,
        ),
        tls_terminated_upstream=True,
        trusted_proxy_hops=1,
    )


def test_production_rejects_development_authenticator(tmp_path: Path) -> None:
    issuer = _Issuer()
    with pytest.raises(ConfigurationError, match="OIDC"):
        create_production_app(
            authenticator=DevelopmentHeaderAuthenticator(enabled=True),
            rate_limiter=_DistributedLimiter(),
            security_audit=_DurableAudit(),
            secret_provider=_SecretProvider(),
            store=_ServerStore(tmp_path / "production.sqlite3"),
            dispatcher=_DistributedDispatcher(),
            security_settings=_production_settings(issuer),
            operational_settings=_operational_settings(tmp_path),
            dependency_settings=_dependency_settings(),
            scenario_ids=("shadow-demo",),
        )


def test_production_rejects_in_memory_rate_limiter(tmp_path: Path) -> None:
    issuer = _Issuer()
    with pytest.raises(ConfigurationError, match="shared rate limiter"):
        create_production_app(
            authenticator=issuer.provider(),
            rate_limiter=InMemoryRateLimiter(),  # type: ignore[arg-type]
            security_audit=_DurableAudit(),
            secret_provider=_SecretProvider(),
            store=SqliteOperationalStore(tmp_path / "production.sqlite3"),  # type: ignore[arg-type]
            dispatcher=_DistributedDispatcher(),
            security_settings=_production_settings(issuer),
            operational_settings=_operational_settings(tmp_path),
            dependency_settings=_dependency_settings(),
            scenario_ids=("shadow-demo",),
        )


def test_production_rejects_in_memory_audit_sink(tmp_path: Path) -> None:
    issuer = _Issuer()
    with pytest.raises(ConfigurationError, match="durable"):
        create_production_app(
            authenticator=issuer.provider(),
            rate_limiter=_DistributedLimiter(),
            security_audit=InMemorySecurityAuditSink(),  # type: ignore[arg-type]
            secret_provider=_SecretProvider(),
            store=SqliteOperationalStore(tmp_path / "production.sqlite3"),  # type: ignore[arg-type]
            dispatcher=_DistributedDispatcher(),
            security_settings=_production_settings(issuer),
            operational_settings=_operational_settings(tmp_path),
            dependency_settings=_dependency_settings(),
            scenario_ids=("shadow-demo",),
        )


def test_production_rejects_process_local_dispatcher(tmp_path: Path) -> None:
    issuer = _Issuer()
    with pytest.raises(ConfigurationError, match="distributed simulation dispatcher"):
        create_production_app(
            authenticator=issuer.provider(),
            rate_limiter=_DistributedLimiter(),
            security_audit=_DurableAudit(),
            secret_provider=_SecretProvider(),
            store=_ServerStore(tmp_path / "production.sqlite3"),
            dispatcher=_ProcessDispatcher(),  # type: ignore[arg-type]
            security_settings=_production_settings(issuer),
            operational_settings=_operational_settings(tmp_path),
            dependency_settings=_dependency_settings(),
            scenario_ids=("shadow-demo",),
        )


def test_production_rejects_single_node_sqlite_store(tmp_path: Path) -> None:
    issuer = _Issuer()
    with pytest.raises(ConfigurationError, match="server-grade operational store"):
        create_production_app(
            authenticator=issuer.provider(),
            rate_limiter=_DistributedLimiter(),
            security_audit=_DurableAudit(),
            secret_provider=_SecretProvider(),
            store=SqliteOperationalStore(tmp_path / "production.sqlite3"),  # type: ignore[arg-type]
            dispatcher=_DistributedDispatcher(),
            security_settings=_production_settings(issuer),
            operational_settings=_operational_settings(tmp_path),
            dependency_settings=_dependency_settings(),
            scenario_ids=("shadow-demo",),
        )


def test_production_rejects_environment_secret_provider(tmp_path: Path) -> None:
    issuer = _Issuer()
    with pytest.raises(ConfigurationError, match="external secret provider"):
        create_production_app(
            authenticator=issuer.provider(),
            rate_limiter=_DistributedLimiter(),
            security_audit=_DurableAudit(),
            secret_provider=EnvironmentSecretProvider(),  # type: ignore[arg-type]
            store=_ServerStore(tmp_path / "production.sqlite3"),
            dispatcher=_DistributedDispatcher(),
            telemetry=_ExternalTelemetry(),
            security_settings=_production_settings(issuer),
            operational_settings=_operational_settings(tmp_path),
            dependency_settings=_dependency_settings(),
            scenario_ids=("shadow-demo",),
        )


def test_production_rejects_missing_external_telemetry(tmp_path: Path) -> None:
    issuer = _Issuer()
    with pytest.raises(ConfigurationError, match="external operational telemetry"):
        create_production_app(
            authenticator=issuer.provider(),
            rate_limiter=_DistributedLimiter(),
            security_audit=_DurableAudit(),
            secret_provider=_SecretProvider(),
            store=_ServerStore(tmp_path / "production.sqlite3"),
            dispatcher=_DistributedDispatcher(),
            security_settings=_production_settings(issuer),
            operational_settings=_operational_settings(tmp_path),
            dependency_settings=_dependency_settings(),
            scenario_ids=("shadow-demo",),
        )


def test_production_without_oidc_configuration_fails() -> None:
    with pytest.raises(ValueError, match="OIDC"):
        SecuritySettings(environment=RuntimeEnvironment.PRODUCTION)


def test_production_without_https_cors_fails() -> None:
    issuer = _Issuer()
    with pytest.raises(ValueError, match="CORS"):
        SecuritySettings(
            environment=RuntimeEnvironment.PRODUCTION,
            authentication_provider=AuthenticationProviderKind.OIDC,
            oidc=issuer.settings(),
            cors_allowed_origins=("http://localhost:5173",),
            hsts_enabled=True,
        )


def test_production_without_hsts_fails() -> None:
    issuer = _Issuer()
    with pytest.raises(ValueError, match="HSTS"):
        SecuritySettings(
            environment=RuntimeEnvironment.PRODUCTION,
            authentication_provider=AuthenticationProviderKind.OIDC,
            oidc=issuer.settings(),
            cors_allowed_origins=("https://command.example.com",),
        )


def test_valid_production_composition_is_created(tmp_path: Path) -> None:
    issuer = _Issuer()
    app = create_production_app(
        authenticator=issuer.provider(),
        rate_limiter=_DistributedLimiter(),
        security_audit=_DurableAudit(),
        secret_provider=_SecretProvider(),
        store=_ServerStore(tmp_path / "production.sqlite3"),
        dispatcher=_DistributedDispatcher(),
        telemetry=_ExternalTelemetry(),
        token_revocations=_DistributedRevocations(),
        security_settings=_production_settings(issuer),
        operational_settings=_operational_settings(tmp_path),
        dependency_settings=_dependency_settings(),
        scenario_ids=("shadow-demo",),
    )
    assert isinstance(app, FastAPI)
    with TestClient(app) as client:
        assert client.get("/health").status_code == 200


def test_production_startup_rejects_invalid_approval_secret(tmp_path: Path) -> None:
    issuer = _Issuer()
    app = create_production_app(
        authenticator=issuer.provider(),
        rate_limiter=_DistributedLimiter(),
        security_audit=_DurableAudit(),
        secret_provider=_ShortSecretProvider(),
        store=_ServerStore(tmp_path / "production.sqlite3"),
        dispatcher=_DistributedDispatcher(),
        telemetry=_ExternalTelemetry(),
        token_revocations=_DistributedRevocations(),
        security_settings=_production_settings(issuer),
        operational_settings=_operational_settings(tmp_path),
        dependency_settings=_dependency_settings(),
        scenario_ids=("shadow-demo",),
    )
    with pytest.raises(ConfigurationError, match="approval secret"), TestClient(app):
        pass


@pytest.mark.parametrize(
    "sensitive_value",
    [
        "Bearer opaque-access-token",
        "Cookie=session-cookie-value",
        "password=do-not-store",
        "secret=do-not-store",
    ],
    ids=("token", "cookie", "password", "secret"),
)
def test_security_audit_centrally_redacts_sensitive_values(sensitive_value: str) -> None:
    event = SecurityAuditEvent(
        event_type=SecurityEventType.AUTHENTICATION_FAILURE,
        subject=sensitive_value,
        request_id="request-1",
        result="failed",
    )
    serialized = event.model_dump_json()
    assert sensitive_value not in serialized
    assert "[REDACTED]" in serialized


async def test_rate_limit_returns_429_and_retry_after(tmp_path: Path) -> None:
    store = SqliteOperationalStore(tmp_path / "rate-limit.sqlite3")
    await store.initialize()
    app = create_app(
        SimulationService(store, ScenarioCatalog(("shadow-demo",))),
        ApprovalService(store),
        HealthService({"store": _healthy}),
        DevelopmentHeaderAuthenticator(enabled=True),
        security_settings=SecuritySettings(simulation_creates_per_minute=1),
        rate_limiter=InMemoryRateLimiter(),
        security_audit=InMemorySecurityAuditSink(),
    )
    client = TestClient(app)
    headers = {"Authorization": "Bearer development:operator:rate-user"}
    assert client.post(
        "/api/v1/simulations", headers=headers, json={"scenario_id": "shadow-demo"}
    ).status_code == 202
    response = client.post(
        "/api/v1/simulations", headers=headers, json={"scenario_id": "shadow-demo"}
    )
    assert response.status_code == 429
    assert int(response.headers["Retry-After"]) >= 1


# ---------------------------------------------------------------- audit B2: lifetime cap, revocation
async def test_token_lifetime_above_the_configured_cap_is_rejected() -> None:
    issuer = _Issuer()
    provider = issuer.provider()  # default cap: 3600 s
    now = datetime.now(UTC)
    ok = issuer.token(overrides={"iat": now, "exp": now + timedelta(minutes=59)})
    assert (await provider.validate_token(ok)).subject == "oidc-user"
    too_long = issuer.token(overrides={"iat": now, "exp": now + timedelta(hours=2)})
    with pytest.raises(AuthenticationError):
        await provider.validate_token(too_long)
    custom = issuer.provider(issuer.settings().model_copy(update={"max_token_lifetime_seconds": 120}))
    with pytest.raises(AuthenticationError):
        await custom.validate_token(issuer.token(overrides={"iat": now, "exp": now + timedelta(minutes=5)}))


async def test_token_id_is_the_jti_or_a_fingerprint_never_the_token() -> None:
    issuer = _Issuer()
    provider = issuer.provider()
    with_jti = await provider.validate_token(issuer.token(overrides={"jti": "abc-123"}))
    assert with_jti.token_id == "abc-123"
    token = issuer.token()  # no jti
    fingerprint = (await provider.validate_token(token)).token_id
    assert fingerprint is not None and fingerprint.startswith("sha256:") and len(fingerprint) == 71
    assert token not in fingerprint
    assert (await provider.validate_token(token)).token_id == fingerprint  # stable per token
    assert (await provider.validate_token(issuer.token(overrides={"sub": "other"}))).token_id != fingerprint


def test_production_rejects_a_missing_or_process_local_revocation_store(tmp_path: Path) -> None:
    issuer = _Issuer()
    for store in (None, InMemoryTokenRevocationStore()):
        with pytest.raises(ConfigurationError, match="shared token revocation store"):
            create_production_app(
                authenticator=issuer.provider(),
                rate_limiter=_DistributedLimiter(),
                security_audit=_DurableAudit(),
                secret_provider=_SecretProvider(),
                store=_ServerStore(tmp_path / "production.sqlite3"),
                dispatcher=_DistributedDispatcher(),
                telemetry=_ExternalTelemetry(),
                token_revocations=store,
                security_settings=_production_settings(issuer),
                operational_settings=_operational_settings(tmp_path),
                dependency_settings=_dependency_settings(),
                scenario_ids=("shadow-demo",),
            )


# ---------------------------------------------------------------- round-4 production composition


def _prod_app(
    tmp_path: Path,
    issuer: _Issuer,
    *,
    audit: _DurableAudit | None = None,
    settings: SecuritySettings | None = None,
    dependencies: ProductionDependencySettings | None = None,
    **extra: Any,
) -> FastAPI:
    return create_production_app(
        authenticator=issuer.provider(),
        rate_limiter=_DistributedLimiter(),
        security_audit=audit or _DurableAudit(),
        secret_provider=_SecretProvider(),
        store=_ServerStore(tmp_path / "production.sqlite3"),
        dispatcher=_DistributedDispatcher(),
        telemetry=_ExternalTelemetry(),
        token_revocations=_DistributedRevocations(),
        security_settings=settings or _production_settings(issuer),
        operational_settings=_operational_settings(tmp_path),
        dependency_settings=dependencies or _dependency_settings(),
        scenario_ids=("shadow-demo",),
        **extra,
    )


def test_production_serves_the_compliance_report_when_an_evidence_root_is_configured(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from art_sim.api.services import compliance_service_from_environment

    issuer = _Issuer()
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    monkeypatch.setenv("ART_COMPLIANCE_EVIDENCE_ROOT", str(evidence))
    settings = _production_settings(issuer).model_copy(update={"platform_organization_id": "platform"})
    app = _prod_app(tmp_path, issuer, settings=settings, compliance_service=compliance_service_from_environment())
    platform = {"Authorization": f"Bearer {issuer.token(roles=('platform_admin',), overrides={'org_id': 'platform'})}"}
    with TestClient(app) as client:
        assert client.get("/api/v1/compliance/report", headers=platform).status_code == 200

    monkeypatch.delenv("ART_COMPLIANCE_EVIDENCE_ROOT")
    assert compliance_service_from_environment() is None  # production: no checkout fallback, never fabricated
    with TestClient(_prod_app(tmp_path, issuer, settings=settings)) as client:
        assert client.get("/api/v1/compliance/report", headers=platform).status_code == 409


def test_production_applies_the_configured_request_body_limit(tmp_path: Path) -> None:
    issuer = _Issuer()
    dependencies = _dependency_settings().model_copy(update={"max_request_bytes": 2048})
    app = _prod_app(tmp_path, issuer, dependencies=dependencies)
    with TestClient(app) as client:
        too_big = client.post("/api/v1/simulations", content=b"x" * 3000)
        assert too_big.status_code == 413 and too_big.json()["error"]["code"] == "REQUEST_TOO_LARGE"

        def stream() -> Any:  # no Content-Length: counted as it streams
            for _ in range(4):
                yield b"x" * 1000

        assert client.post("/api/v1/simulations", content=stream()).status_code == 413
        assert client.post("/api/v1/simulations", content=b"x" * 500).status_code == 401  # under the cap: reaches auth


async def test_jwks_outage_is_a_503_and_not_an_authentication_failure(tmp_path: Path) -> None:
    issuer = _Issuer()

    async def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("idp unreachable", request=request)

    store = SqliteOperationalStore(tmp_path / "outage.sqlite3")
    await store.initialize()
    audit = InMemorySecurityAuditSink()
    settings = SecuritySettings(
        environment=RuntimeEnvironment.STAGING,
        authentication_provider=AuthenticationProviderKind.OIDC,
        oidc=issuer.settings(),
    )
    app = create_app(
        SimulationService(store, ScenarioCatalog(("shadow-demo",))),
        ApprovalService(store),
        HealthService({"store": _healthy}),
        OidcIdentityProvider(settings.oidc, httpx.AsyncClient(transport=httpx.MockTransport(down))),  # type: ignore[arg-type]
        security_settings=settings,
        rate_limiter=InMemoryRateLimiter(),
        security_audit=audit,
    )
    out = TestClient(app).get("/api/v1/simulations", headers={"Authorization": f"Bearer {issuer.token()}"})
    assert out.status_code == 503 and out.json()["error"]["code"] == "DEPENDENCY_UNAVAILABLE"
    assert SecurityEventType.AUTHENTICATION_FAILURE not in [e.event_type for e in await audit.recent(limit=50)]
