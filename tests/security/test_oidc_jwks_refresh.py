"""JWKS refresh is rate-limited: forged ``kid`` values must not drive IdP traffic or readiness."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from art_sim.domain.exceptions import AuthenticationError, DependencyUnavailableError
from art_sim.security.providers import oidc as oidc_module
from art_sim.security.providers.oidc import OidcIdentityProvider, OidcSettings

ISSUER = "https://identity.example.com"
COOLDOWN = 30


class _Clock:
    def __init__(self) -> None:
        self.now = 1_000.0

    def __call__(self) -> float:
        return self.now


class _Idp:
    """Fake IdP: serves a mutable JWKS and counts fetches; can be switched to failing."""

    def __init__(self) -> None:
        self.keys: dict[str, rsa.RSAPrivateKey] = {}
        self.fetches = 0
        self.failing = False
        self.add_key("key-1")

    def add_key(self, kid: str) -> None:
        self.keys[kid] = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def jwks(self) -> dict[str, Any]:
        keys = []
        for kid, private in self.keys.items():
            jwk = json.loads(RSAAlgorithm.to_jwk(private.public_key()))
            jwk["kid"] = kid
            keys.append(jwk)
        return {"keys": keys}

    def token(self, kid: str, **extra: Any) -> str:
        now = datetime.now(UTC)
        claims = {
            **extra,
            "iss": ISSUER,
            "aud": "art-sim",
            "sub": "oidc-user",
            "iat": now,
            "exp": now + timedelta(minutes=5),
            "roles": ["operator"],
            "org_id": "org-alpha",
        }
        return jwt.encode(claims, self.keys[kid], algorithm="RS256", headers={"kid": kid})

    def provider(self) -> OidcIdentityProvider:
        async def handler(_: httpx.Request) -> httpx.Response:
            self.fetches += 1
            if self.failing:
                return httpx.Response(503)
            return httpx.Response(200, json=self.jwks())

        return OidcIdentityProvider(
            OidcSettings(
                issuer=ISSUER,
                audience="art-sim",
                jwks_url=f"{ISSUER}/.well-known/jwks.json",
                jwks_min_refresh_seconds=COOLDOWN,
            ),
            httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        )


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> _Clock:
    fake = _Clock()
    monkeypatch.setattr(oidc_module, "monotonic", fake)
    # Retries inside a failed fetch must not really sleep.
    monkeypatch.setattr(oidc_module, "wait_exponential_jitter", lambda **_: lambda _state: 0)
    return fake


async def test_unknown_kid_flood_triggers_a_single_fetch(clock: _Clock) -> None:
    idp = _Idp()
    provider = idp.provider()
    await provider.validate_token(idp.token("key-1"))
    assert idp.fetches == 1

    idp.add_key("forged")
    forged = idp.token("forged")  # kid absent from the served JWKS
    del idp.keys["forged"]
    for _ in range(25):
        with pytest.raises(AuthenticationError):
            await provider.validate_token(forged)
    assert idp.fetches == 2  # one forced refresh, then the cooldown: cached keys still serve key-1
    await provider.validate_token(idp.token("key-1"))


@pytest.mark.parametrize("auth_time", [1e20, -1e20, 1e308, 2**80])
async def test_absurd_auth_time_is_an_authentication_failure_not_a_server_error(clock: _Clock, auth_time: float) -> None:
    idp = _Idp()
    provider = idp.provider()
    with pytest.raises(AuthenticationError):
        await provider.validate_token(idp.token("key-1", auth_time=auth_time))
    assert (await provider.validate_token(idp.token("key-1"))).subject == "oidc-user"  # sane tokens still work


async def test_unknown_kid_causes_one_fetch_per_cooldown_window(clock: _Clock) -> None:
    idp = _Idp()
    provider = idp.provider()
    await provider.validate_token(idp.token("key-1"))
    idp.add_key("ghost")
    forged = idp.token("ghost")
    del idp.keys["ghost"]

    clock.now += COOLDOWN + 1
    for _ in range(5):
        with pytest.raises(AuthenticationError):
            await provider.validate_token(forged)
    assert idp.fetches == 2


async def test_key_rotation_is_accepted_immediately_and_again_after_cooldown(clock: _Clock) -> None:
    idp = _Idp()
    provider = idp.provider()
    await provider.validate_token(idp.token("key-1"))

    idp.add_key("key-2")  # a first rotation is fetched at once: no forced refresh happened yet
    assert (await provider.validate_token(idp.token("key-2"))).subject == "oidc-user"
    assert idp.fetches == 2

    idp.add_key("key-3")
    rotated = idp.token("key-3")
    with pytest.raises(AuthenticationError):  # inside the cooldown the next new kid is not fetched
        await provider.validate_token(rotated)
    assert idp.fetches == 2

    clock.now += COOLDOWN
    assert (await provider.validate_token(rotated)).subject == "oidc-user"
    assert idp.fetches == 3


async def test_health_ok_with_cached_keys_while_idp_fails(clock: _Clock) -> None:
    idp = _Idp()
    provider = idp.provider()
    await provider.health_check()
    assert idp.fetches == 1

    idp.failing = True
    clock.now += 60  # well inside the 300 s default cache lifetime
    await provider.health_check()
    assert idp.fetches == 1


async def test_health_fails_when_cache_empty_or_expired_and_idp_fails(clock: _Clock) -> None:
    idp = _Idp()
    idp.failing = True
    provider = idp.provider()
    with pytest.raises(DependencyUnavailableError):
        await provider.health_check()

    idp.failing = False
    clock.now += 6  # a failed refresh is remembered for a few seconds so queued callers fail fast
    await provider.health_check()
    idp.failing = True
    clock.now += 301  # cache expired
    with pytest.raises(DependencyUnavailableError):
        await provider.health_check()
    with pytest.raises(DependencyUnavailableError):  # a token validated during the outage is not a bad credential
        await provider.validate_token(idp.token("key-1"))
