"""The OIDC adapter against a REAL identity provider (Keycloak) over TLS.

Unit tests sign their own tokens, so they cannot reveal an interoperability gap with a genuine
IdP. This suite starts from what Keycloak really issues: a token without ``nbf``, a roles claim
produced by a protocol mapper, an audience mapper and a hard-coded ``org_id`` per client.

Run ``deploy/dev-idp/up.sh`` first (throw-away Keycloak, self-signed certificate); the suite sets
``ART_OIDC_KEYCLOAK_CA`` automatically when the default location exists and is skipped otherwise.
"""

from __future__ import annotations

import os
import ssl
from collections.abc import AsyncGenerator
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from art_sim.api.app import create_app
from art_sim.api.services import ApprovalService, ScenarioCatalog, SimulationService
from art_sim.domain.exceptions import AuthenticationError, DependencyUnavailableError
from art_sim.platform.config import RuntimeEnvironment
from art_sim.platform.health import HealthService
from art_sim.platform.sqlite import SqliteOperationalStore
from art_sim.security.audit import InMemorySecurityAuditSink
from art_sim.security.config import AuthenticationProviderKind, SecuritySettings
from art_sim.security.providers.oidc import OidcIdentityProvider, OidcSettings
from art_sim.security.rate_limit import InMemoryRateLimiter

ISSUER = "https://localhost:8443/realms/art"
_DEFAULT_CA = Path(__file__).resolve().parents[2] / "deploy" / "dev-idp" / "certs" / "cert.pem"
CA = Path(os.getenv("ART_OIDC_KEYCLOAK_CA", str(_DEFAULT_CA)))


def _tls() -> ssl.SSLContext:
    return ssl.create_default_context(cafile=str(CA))

TOKEN_URL = f"{ISSUER}/protocol/openid-connect/token"


async def _healthy() -> None:
    """Deterministic readiness dependency."""


def _token(client_id: str, username: str, password: str) -> str:
    response = httpx.post(
        TOKEN_URL,
        data={"grant_type": "password", "client_id": client_id, "username": username, "password": password},
        verify=_tls(),
        timeout=10,
    )
    response.raise_for_status()
    return str(response.json()["access_token"])


def _alice(org: str) -> str:
    return _token(f"art-sim-{org}", "alice", "dev-only-alice-pw")


@pytest.fixture(scope="module", autouse=True)
def _require_keycloak() -> None:
    if not CA.is_file():
        pytest.skip("No dev Keycloak: run deploy/dev-idp/up.sh")
    try:
        httpx.get(f"{ISSUER}/.well-known/openid-configuration", verify=_tls(), timeout=3).raise_for_status()
    except httpx.HTTPError:
        pytest.skip("Keycloak is not reachable on https://localhost:8443")


def _settings(**overrides: object) -> OidcSettings:
    values: dict[str, object] = {
        "issuer": ISSUER,
        "audience": "art-sim",
        "jwks_url": f"{ISSUER}/protocol/openid-connect/certs",
    }
    values.update(overrides)
    return OidcSettings(**values)  # type: ignore[arg-type]


@pytest.fixture
async def provider() -> AsyncGenerator[OidcIdentityProvider]:
    client = httpx.AsyncClient(verify=_tls(), timeout=5.0, follow_redirects=False)
    instance = OidcIdentityProvider(_settings(), client=client)
    yield instance
    await instance.close()


async def test_real_idp_readiness_and_valid_token_are_accepted(provider: OidcIdentityProvider) -> None:
    await provider.health_check()  # JWKS fetched over verified TLS
    identity = await provider.validate_token(_alice("acme"))
    assert identity.organization_id == "acme"
    assert {role.value for role in identity.roles} == {"operator"}
    assert identity.issuer == ISSUER


async def test_organization_comes_only_from_the_verified_claim(provider: OidcIdentityProvider) -> None:
    assert (await provider.validate_token(_alice("globex"))).organization_id == "globex"


async def test_a_real_token_for_another_audience_or_issuer_is_rejected() -> None:
    client = httpx.AsyncClient(verify=_tls(), timeout=5.0)
    try:
        for overrides in ({"audience": "someone-else"}, {"issuer": "https://localhost:8443/realms/other"}):
            with pytest.raises(AuthenticationError):
                await OidcIdentityProvider(_settings(**overrides), client=client).validate_token(_alice("acme"))
    finally:
        await client.aclose()


async def test_a_tampered_real_token_is_rejected(provider: OidcIdentityProvider) -> None:
    head, body, signature = _alice("acme").split(".")
    flipped = ("A" if signature[0] != "A" else "B") + signature[1:]
    with pytest.raises(AuthenticationError):
        await provider.validate_token(f"{head}.{body}.{flipped}")


async def test_a_viewer_without_operator_role_is_not_an_operator(provider: OidcIdentityProvider) -> None:
    identity = await provider.validate_token(_token("art-sim-acme", "vera", "dev-only-vera-pw"))
    assert {role.value for role in identity.roles} == {"viewer"}


async def test_untrusted_tls_is_a_provider_outage_not_an_acceptance() -> None:
    # No CA bundle -> the self-signed certificate must not be trusted.
    client = httpx.AsyncClient(timeout=5.0)
    try:
        with pytest.raises(DependencyUnavailableError):
            await OidcIdentityProvider(_settings(), client=client).health_check()
    finally:
        await client.aclose()


async def test_tenant_isolation_end_to_end_with_real_tokens(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The app runs on TestClient's own event loop, so the provider must build its own HTTP
    # client (as in production); it trusts the dev CA through the standard SSL_CERT_FILE.
    monkeypatch.setenv("SSL_CERT_FILE", str(CA))
    store = SqliteOperationalStore(tmp_path / "keycloak.sqlite3")
    await store.initialize()
    settings = SecuritySettings(
        environment=RuntimeEnvironment.STAGING,
        authentication_provider=AuthenticationProviderKind.OIDC,
        oidc=_settings(),
    )
    app = create_app(
        SimulationService(store, ScenarioCatalog(("shadow-demo",))),
        ApprovalService(store),
        HealthService({"store": _healthy}),
        OidcIdentityProvider(_settings()),
        security_settings=settings,
        rate_limiter=InMemoryRateLimiter(),
        security_audit=InMemorySecurityAuditSink(),
    )
    api = TestClient(app)
    acme = {"Authorization": f"Bearer {_alice('acme')}"}
    globex = {"Authorization": f"Bearer {_alice('globex')}"}

    created = api.post("/api/v1/simulations", headers=acme, json={"scenario_id": "shadow-demo"})
    assert created.status_code == 202
    run_id = created.json()["run_id"]

    assert api.get(f"/api/v1/simulations/{run_id}", headers=acme).status_code == 200
    assert api.get(f"/api/v1/simulations/{run_id}", headers=globex).status_code == 404
    assert api.get("/api/v1/simulations", headers=globex).json()["items"] == []
    assert [r["run_id"] for r in api.get("/api/v1/simulations", headers=acme).json()["items"]] == [run_id]
    assert api.get(f"/api/v1/simulations/{run_id}").status_code == 401
