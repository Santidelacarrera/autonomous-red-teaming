"""Round 6 API hardening: readiness cache, failure-only address bucket, audit flood, OIDC, MFA, broker queue."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from jwt.algorithms import RSAAlgorithm

from art_sim.adapters.redis_streams_broker import RedisStreamsBrokerTransport
from art_sim.api import app as app_module
from art_sim.api import compose
from art_sim.api.app import create_app
from art_sim.api.security import DevelopmentHeaderAuthenticator
from art_sim.api.services import ApprovalService, ScenarioCatalog, SimulationService
from art_sim.domain.exceptions import AuthenticationError, ExternalDependencyError
from art_sim.platform.health import HealthService
from art_sim.platform.sqlite import SqliteOperationalStore
from art_sim.security.audit import InMemorySecurityAuditSink, SecurityEventType
from art_sim.security.config import SecuritySettings
from art_sim.security.providers.oidc import OidcIdentityProvider, OidcSettings
from art_sim.security.rate_limit import InMemoryRateLimiter

VALID = {"Authorization": "Bearer development:admin:root-a#tenant-a"}
INVALID = {"Authorization": "Bearer not-a-valid-token"}


async def _healthy() -> None:
    """Deterministic readiness dependency."""


async def _app(
    tmp_path: Path,
    settings: SecuritySettings | None = None,
    audit: InMemorySecurityAuditSink | None = None,
    health: HealthService | None = None,
) -> Any:
    store = SqliteOperationalStore(tmp_path / "r6.sqlite3")
    await store.initialize()
    return create_app(
        SimulationService(store, ScenarioCatalog(("shadow-demo",))),
        ApprovalService(store),
        health or HealthService({"store": _healthy}),
        DevelopmentHeaderAuthenticator(enabled=True),
        security_settings=settings,
        rate_limiter=InMemoryRateLimiter(),
        security_audit=audit or InMemorySecurityAuditSink(),
    )


# ------------------------------------------------------------------------------------ F1
async def test_readiness_probes_run_once_per_window_for_concurrent_callers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = {"pg": 0, "redis": 0}

    def probe(name: str) -> Callable[[], Any]:
        async def run() -> None:
            calls[name] += 1
            await asyncio.sleep(0.05)  # long enough for every caller to queue behind the first

        return run

    clock = [1_000.0]
    monkeypatch.setattr(app_module, "monotonic", lambda: clock[0])
    app = await _app(tmp_path, health=HealthService({"pg": probe("pg"), "redis": probe("redis")}))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as client:
        responses = await asyncio.gather(*(client.get("/readiness") for _ in range(200)))
        assert {r.status_code for r in responses} == {200}
        assert calls == {"pg": 1, "redis": 1}
        assert (await client.get("/readiness")).status_code == 200  # still inside the window
        assert calls == {"pg": 1, "redis": 1}
        clock[0] += 6.0  # the window has elapsed: the next call probes again
        assert (await client.get("/readiness")).status_code == 200
        assert calls == {"pg": 2, "redis": 2}


async def test_unready_result_is_cached_too(tmp_path: Path) -> None:
    calls = 0

    async def failing() -> None:
        nonlocal calls
        calls += 1
        raise RuntimeError("down")

    app = await _app(tmp_path, health=HealthService({"pg": failing}))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as client:
        statuses = [(await client.get("/readiness")).status_code for _ in range(5)]
    assert statuses == [503] * 5 and calls == 1


# ------------------------------------------------------------------------------------ F2
def _auth_settings(**overrides: object) -> SecuritySettings:
    base: dict[str, object] = {"auth_requests_per_minute": 5, "user_requests_per_minute": 1000}
    return SecuritySettings(**{**base, **overrides})  # type: ignore[arg-type]


async def test_valid_traffic_does_not_spend_the_address_bucket_but_failures_do(tmp_path: Path) -> None:
    client = TestClient(await _app(tmp_path, _auth_settings()))
    assert [client.get("/api/v1/identity", headers=VALID).status_code for _ in range(20)] == [200] * 20
    bad = [client.get("/api/v1/identity", headers=INVALID) for _ in range(7)]
    assert [r.status_code for r in bad] == [401] * 5 + [429] * 2
    assert bad[-1].json()["error"]["code"] == "RATE_LIMIT_EXCEEDED"
    assert "Retry-After" in bad[-1].headers
    # An address that is brute-forcing is refused before authentication, even with a valid token.
    assert client.get("/api/v1/identity", headers=VALID).status_code == 429


# ------------------------------------------------------------------------------------ F3
async def test_a_denial_flood_writes_one_audit_event_but_counts_every_denial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(app_module, "monotonic", lambda: 1_000.0)  # pin the window: a flood must not straddle two
    audit = InMemorySecurityAuditSink()
    app = await _app(tmp_path, _auth_settings(), audit)
    client = TestClient(app)
    codes = [client.get("/api/v1/identity", headers=INVALID).status_code for _ in range(505)]
    assert codes.count(429) == 500
    events = [e for e in await audit.recent(200) if e.event_type is SecurityEventType.RATE_LIMIT_EXCEEDED]
    assert len(events) == 1


async def test_a_user_bucket_denial_is_audited_once_and_other_buckets_still_audit(tmp_path: Path) -> None:
    audit = InMemorySecurityAuditSink()
    client = TestClient(await _app(tmp_path, _auth_settings(user_requests_per_minute=1), audit))
    other = {"Authorization": "Bearer development:admin:root-b#tenant-a"}
    for headers in (VALID, other):
        assert [client.get("/api/v1/identity", headers=headers).status_code for _ in range(10)] == [200] + [429] * 9
    events = [e for e in await audit.recent(200) if e.event_type is SecurityEventType.RATE_LIMIT_EXCEEDED]
    assert len(events) == 2  # one per (policy, key), not one per denied request


# ------------------------------------------------------------------------------------ F4 / F5
class _Idp:
    def __init__(self, issuer: str) -> None:
        self.issuer = issuer
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.fetches = 0
        self.fail = False

    def provider(self) -> OidcIdentityProvider:
        jwk = json.loads(RSAAlgorithm.to_jwk(self.key.public_key()))
        jwk.update(kid="k1", use="sig", alg="RS256")

        async def handler(_: httpx.Request) -> httpx.Response:
            self.fetches += 1
            await asyncio.sleep(0.05)
            if self.fail:
                raise httpx.ConnectError("idp down")
            return httpx.Response(200, json={"keys": [jwk]})

        return OidcIdentityProvider(
            OidcSettings(
                issuer=self.issuer,
                audience="art-sim",
                jwks_url="https://idp.example/.well-known/jwks.json",
            ),
            httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        )

    def token(self, iss: str) -> str:
        now = datetime.now(UTC)
        claims = {
            "iss": iss,
            "aud": "art-sim",
            "sub": "u1",
            "iat": now,
            "exp": now + timedelta(minutes=5),
            "roles": ["operator"],
            "org_id": "org-alpha",
        }
        return jwt.encode(claims, self.key, algorithm="RS256", headers={"kid": "k1"})


@pytest.mark.parametrize("configured", ["https://idp.example/", "https://idp.example"])
async def test_issuer_is_compared_exactly_including_a_trailing_slash(configured: str) -> None:
    idp = _Idp(configured)
    provider = idp.provider()
    identity = await provider.validate_token(idp.token(configured))
    assert identity.issuer == configured
    other = configured.rstrip("/") if configured.endswith("/") else configured + "/"
    with pytest.raises(AuthenticationError):
        await provider.validate_token(idp.token(other))


def test_issuer_must_still_be_https() -> None:
    with pytest.raises(ValueError):
        OidcSettings(issuer="http://idp.example/", audience="a", jwks_url="https://idp.example/jwks")


async def test_failed_jwks_refresh_makes_queued_validations_fail_fast() -> None:
    idp = _Idp("https://idp.example")
    idp.fail = True
    provider = idp.provider()
    token = idp.token("https://idp.example")
    results = await asyncio.gather(*(provider.validate_token(token) for _ in range(10)), return_exceptions=True)
    assert all(isinstance(r, ExternalDependencyError) for r in results)
    assert idp.fetches == 3  # a single retry cycle (3 attempts), not ten
    idp.fail = False
    with pytest.raises(ExternalDependencyError):  # still inside the backoff: expired keys are never served
        await provider.validate_token(token)
    assert idp.fetches == 3


# ------------------------------------------------------------------------------------ F6
async def test_missing_mfa_is_reported_with_a_dedicated_error_code(tmp_path: Path) -> None:
    settings = SecuritySettings(mfa_required_for_sensitive_actions=True)
    client = TestClient(await _app(tmp_path, settings))
    for url, body in (
        (f"/api/v1/simulations/{UUID(int=1)}/approval", {"decision": "approved", "reason": "Reviewed simulated evidence."}),
        (f"/api/v1/mesh/incidents/{UUID(int=7)}/approve", {"artifact_sha256": "a" * 64}),
    ):
        response = client.post(url, headers=VALID, json=body)
        assert response.status_code == 403, url
        error = response.json()["error"]
        assert error["code"] == "MFA_REQUIRED"
        assert error["message"] == "Step-up (MFA) authentication is required for this action"
    forbidden = client.get("/api/v1/security/status", headers={"Authorization": "Bearer development:viewer:v#tenant-a"})
    assert forbidden.status_code == 403 and forbidden.json()["error"]["code"] == "FORBIDDEN"


# ------------------------------------------------------------------------------------ F7
class _Stop(Exception):
    pass


async def test_production_broker_transport_uses_the_configured_queue_as_key_prefix(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    env = {
        "ART_ENV": "production",
        "ART_AUTH_MODE": "oidc",
        "ART_OIDC_ISSUER": "https://identity.example.com",
        "ART_OIDC_AUDIENCE": "art-sim",
        "ART_OIDC_JWKS_URL": "https://identity.example.com/.well-known/jwks.json",
        "ART_CORS_ALLOWED_ORIGINS": "https://command.example.com",
        "ART_HSTS_ENABLED": "true",
        "ART_RATE_LIMIT_ENABLED": "true",
        "ART_MFA_REQUIRED_FOR_SENSITIVE_ACTIONS": "false",
        "ART_BROKER_PROVIDER": "redis_streams",
        "ART_BROKER_ENDPOINT": "rediss://broker.example.com",
        "ART_BROKER_QUEUE": "staging-eu",
        "ART_BROKER_CREDENTIAL_SECRET_NAME": "ART_BROKER_CREDENTIAL",
        "ART_DATABASE_PROVIDER": "postgresql",
        "ART_DATABASE_DSN_SECRET_NAME": "ART_DATABASE_DSN",
        "ART_SECRET_PROVIDER": "mounted",
        "ART_APPROVAL_SECRET_NAME": "ART_SIM_APPROVAL_SECRET",
        "ART_AUDIT_PROVIDER": "jsonl_file",
        "ART_AUDIT_RETENTION_DAYS": "365",
        "ART_TELEMETRY_PROVIDER": "otlp",
        "ART_RATE_LIMIT_PROVIDER": "redis",
        "ART_SIMULATION_RETENTION_DAYS": "90",
        "ART_RESULT_RETENTION_DAYS": "90",
        "ART_CHECKPOINT_RETENTION_DAYS": "30",
        "ART_DEAD_LETTER_RETENTION_DAYS": "30",
        "ART_TELEMETRY_RETENTION_DAYS": "30",
        "ART_TLS_TERMINATED_UPSTREAM": "true",
        "ART_TRUSTED_PROXY_HOPS": "1",
        "ART_RATE_LIMIT_ENDPOINT": "redis://127.0.0.1:65500/0",
        "ART_OTLP_ENDPOINT": "http://127.0.0.1:65501",
        "ART_SECRETS_DIR": str(tmp_path),
    }
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    (tmp_path / "ART_SIM_APPROVAL_SECRET").write_text("x" * 48, encoding="utf-8")
    (tmp_path / "ART_DATABASE_DSN").write_text("postgresql://u:p@127.0.0.1:1/d", encoding="utf-8")
    (tmp_path / "ART_BROKER_CREDENTIAL").write_text("rediss://127.0.0.1:65502/0", encoding="utf-8")

    async def fake_pool(*_: object, **__: object) -> object:
        return object()

    seen: dict[str, Any] = {}

    def capture(_: str, settings: Any) -> None:
        seen["settings"] = settings
        raise _Stop

    monkeypatch.setattr(compose, "create_coordinator_pool", fake_pool)
    monkeypatch.setattr(RedisStreamsBrokerTransport, "from_url", staticmethod(capture))
    with pytest.raises(_Stop):
        await compose.build_production_app()
    assert seen["settings"].jobs_stream == "staging-eu:jobs"
