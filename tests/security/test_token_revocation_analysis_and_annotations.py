"""Audit findings B1 (annotation domain), B2 (logout revocation) and B3 (analysis off the event loop)."""

from __future__ import annotations

import asyncio
import re
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import ClassVar

import httpx
import pytest
from fastapi.testclient import TestClient

from art_sim.api.app import create_app
from art_sim.api.services import (
    ApprovalService,
    ExposureService,
    ScenarioCatalog,
    SimulationService,
)
from art_sim.domain.exceptions import AuthenticationError, DependencyUnavailableError
from art_sim.platform.health import HealthService
from art_sim.platform.sqlite import SqliteOperationalStore
from art_sim.security.audit import InMemorySecurityAuditSink
from art_sim.security.config import SecuritySettings
from art_sim.security.identity import (
    ApiRole,
    AuthenticationContext,
    AuthenticationMethod,
    Identity,
    IdentityProviderCapability,
)
from art_sim.security.permissions import permissions_for_roles
from art_sim.security.rate_limit import InMemoryRateLimiter
from art_sim.security.revocation import InMemoryTokenRevocationStore, RevocationScope
from art_sim.security.sessions import RevokingSession
from art_sim.worker.fixtures import shadow_scenario_catalog

REPO = Path(__file__).resolve().parents[2]


async def _healthy() -> None:
    """Deterministic readiness dependency."""


class _TokenAuth:
    """Authenticator whose identity carries a token id, like an OIDC access token does."""

    provider_kind = "development"
    deployment_capability: ClassVar[IdentityProviderCapability] = IdentityProviderCapability.DEVELOPMENT

    async def authenticate(self, authorization: str | None) -> Identity:
        if authorization is None or not authorization.startswith("Bearer tok-"):
            raise AuthenticationError("Authentication is required")
        token = authorization.removeprefix("Bearer ")
        roles = frozenset({ApiRole.OPERATOR})
        return Identity(
            subject=f"user-{token}",
            issuer="test",
            organization_id="org-a",
            roles=roles,
            permissions=permissions_for_roles(roles),
            authentication=AuthenticationContext(method=AuthenticationMethod.DEVELOPMENT, authenticated_at=datetime.now(UTC)),
            token_id=token,
        )

    async def get_identity(self, authorization: str | None) -> Identity:
        return await self.authenticate(authorization)

    async def validate_token(self, token: str) -> Identity:
        return await self.authenticate(f"Bearer {token}")

    async def health_check(self) -> None:
        return None

    async def close(self) -> None:
        return None


async def _app(tmp_path: Path, store: object, settings: SecuritySettings | None = None, **kwargs: object):  # type: ignore[no-untyped-def]
    db = SqliteOperationalStore(tmp_path / "r.sqlite3")
    await db.initialize()
    scenarios = shadow_scenario_catalog()
    return create_app(
        SimulationService(db, ScenarioCatalog(tuple(s.scenario_id for s in scenarios))),
        ApprovalService(db),
        HealthService({"store": _healthy}),
        _TokenAuth(),
        security_settings=settings,
        rate_limiter=InMemoryRateLimiter(),
        security_audit=kwargs.pop("audit", InMemorySecurityAuditSink()),  # type: ignore[arg-type]
        exposure_service=ExposureService(scenarios),
        session_lifecycle=RevokingSession(store, 120) if store is not None else None,  # type: ignore[arg-type]
        token_revocations=store,  # type: ignore[arg-type]
    )


# ------------------------------------------------------------------------------------ B2
async def test_logout_revokes_the_token_server_side_and_only_that_token(tmp_path: Path) -> None:
    audit = InMemorySecurityAuditSink()
    client = TestClient(await _app(tmp_path, InMemoryTokenRevocationStore(), audit=audit))
    mine = {"Authorization": "Bearer tok-mine"}
    other = {"Authorization": "Bearer tok-other"}
    assert client.get("/api/v1/identity", headers=mine).status_code == 200
    assert client.post("/api/v1/logout", headers=mine).status_code == 204
    replay = client.get("/api/v1/identity", headers=mine)  # signature and expiry would still be fine
    assert replay.status_code == 401 and replay.json()["error"]["code"] == "AUTHENTICATION_REQUIRED"
    assert client.get("/api/v1/identity", headers=other).status_code == 200  # no collateral damage
    failures = [e for e in await audit.recent(50) if e.event_type.value == "authentication.failure"]
    assert any(e.subject == "user-tok-mine" and e.organization_id == "org-a" for e in failures)


async def test_without_a_revocation_store_logout_does_not_revoke(tmp_path: Path) -> None:
    client = TestClient(await _app(tmp_path, None))
    headers = {"Authorization": "Bearer tok-x"}
    assert client.post("/api/v1/logout", headers=headers).status_code == 204
    assert client.get("/api/v1/identity", headers=headers).status_code == 200  # documents the old behaviour


class _BrokenStore(InMemoryTokenRevocationStore):
    scope: ClassVar[RevocationScope] = RevocationScope.DISTRIBUTED

    async def is_revoked(self, token_id: str) -> bool:
        raise DependencyUnavailableError("Token revocation store is unavailable")


async def test_an_unreachable_revocation_store_fails_closed(tmp_path: Path) -> None:
    client = TestClient(await _app(tmp_path, _BrokenStore()))
    response = client.get("/api/v1/identity", headers={"Authorization": "Bearer tok-x"})
    assert response.status_code == 503  # never accepted while revocation cannot be checked


async def test_in_memory_store_expires_entries_and_stays_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = [1000.0]
    monkeypatch.setattr("art_sim.security.revocation.monotonic", lambda: clock[0])
    store = InMemoryTokenRevocationStore(max_entries=2)
    await store.revoke("a", 10)
    assert await store.is_revoked("a") and not await store.is_revoked("b")
    clock[0] += 11
    assert not await store.is_revoked("a")  # the token could no longer be accepted anyway
    await store.revoke("x", 100)
    await store.revoke("y", 50)
    await store.revoke("z", 200)  # full: evicts the entry closest to expiry ("y")
    assert await store.is_revoked("x") and await store.is_revoked("z") and not await store.is_revoked("y")
    with pytest.raises(ValueError, match="ttl_seconds"):
        await store.revoke("w", 0)
    with pytest.raises(ValueError, match="max_entries"):
        InMemoryTokenRevocationStore(max_entries=0)


# ------------------------------------------------------------------------------------ B3
async def test_exposure_analysis_runs_off_the_event_loop(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    app = await _app(tmp_path, None)
    headers = {"Authorization": "Bearer tok-a"}

    def slow_analyse(self: ExposureService, scenario_id: str) -> dict[str, object]:
        time.sleep(0.5)  # a blocking, CPU-like computation
        return {"data_source": "test"}

    monkeypatch.setattr(ExposureService, "analyse", slow_analyse)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as client:
        run_id = (
            await client.post("/api/v1/simulations", headers=headers, json={"scenario_id": "shadow-demo"})
        ).json()["run_id"]
        gaps: list[float] = []
        stop = asyncio.Event()

        async def heartbeat() -> None:
            # Ticks every 10 ms while the analysis runs; a blocked event loop shows up as a long gap.
            last = time.perf_counter()
            while not stop.is_set():
                await asyncio.sleep(0.01)
                now = time.perf_counter()
                gaps.append(now - last)
                last = now

        ticker = asyncio.create_task(heartbeat())
        started = time.perf_counter()
        response = await client.get(f"/api/v1/simulations/{run_id}/exposure", headers=headers)
        total = time.perf_counter() - started
        stop.set()
        await ticker
    assert response.status_code == 200
    assert total >= 0.5  # the analysis really was slow...
    assert max(gaps) < 0.25  # ...and the event loop kept running meanwhile (a blocked loop shows a ~0.5 s gap)


async def test_analysis_has_its_own_per_user_rate_policy(tmp_path: Path) -> None:
    settings = SecuritySettings(analysis_requests_per_minute=2, user_requests_per_minute=1000, auth_requests_per_minute=1000)
    client = TestClient(await _app(tmp_path, None, settings))
    headers = {"Authorization": "Bearer tok-a"}
    run_id = client.post("/api/v1/simulations", headers=headers, json={"scenario_id": "shadow-demo"}).json()["run_id"]
    codes = [client.get(f"/api/v1/simulations/{run_id}/exposure", headers=headers).status_code for _ in range(3)]
    assert codes == [200, 200, 429]
    assert client.get("/api/v1/identity", headers=headers).status_code == 200  # other endpoints unaffected


# ------------------------------------------------------------------------------------ B1
def test_generated_manifests_use_the_platforms_own_annotation_domain() -> None:
    from art_sim.remediation.annotations import ANNOTATION_DOMAIN

    assert ANNOTATION_DOMAIN.endswith(".invalid")  # reserved TLD: can never collide with a real owner
    sources = [
        REPO / "src/art_sim/remediation/generator.py",
        REPO / "src/art_sim/remediation/exporters.py",
        REPO / "scripts/seed_db.py",
    ]
    for path in sources:
        assert "openai.com" not in path.read_text(encoding="utf-8"), path
    generator = (REPO / "src/art_sim/remediation/generator.py").read_text(encoding="utf-8")
    assert len(re.findall(r"\{ANNOTATION_DOMAIN\}/", generator)) == 2
