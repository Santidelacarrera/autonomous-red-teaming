"""OIDC access-token verification with strict claims and rotating JWKS."""

from __future__ import annotations

import asyncio
import hashlib
import re
from datetime import UTC, datetime
from time import monotonic
from typing import Any, ClassVar

import httpx
import jwt
from pydantic import BaseModel, ConfigDict, Field, ValidationInfo, field_validator, model_validator
from tenacity import (
    AsyncRetrying,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential_jitter,
)

from art_sim.domain.exceptions import (
    AuthenticationError,
    DependencyUnavailableError,
    ExternalDependencyError,
)
from art_sim.security.identity import (
    ORGANIZATION_ID_PATTERN,
    ApiRole,
    AuthenticationContext,
    AuthenticationMethod,
    AuthenticationStrength,
    Identity,
    IdentityProviderCapability,
)
from art_sim.security.permissions import permissions_for_roles

# After a failed JWKS fetch cycle, callers already queued on the lock fail fast instead of each
# repeating a full retry cycle (N x 15 s hangs). Expired keys are never served meanwhile.
_FAILED_REFRESH_BACKOFF_SECONDS = 5.0


class OidcSettings(BaseModel):
    """Validated public OIDC resource-server configuration."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    issuer: str = Field(min_length=8, max_length=512)
    audience: str = Field(min_length=1, max_length=256)
    jwks_url: str = Field(min_length=8, max_length=1024)
    algorithms: tuple[str, ...] = ("RS256",)
    jwks_cache_seconds: int = Field(default=300, ge=30, le=86_400)
    clock_skew_seconds: int = Field(default=30, ge=0, le=300)
    # Longest accepted ``exp - iat``. Bounds how long a stolen or logged-out token could matter and
    # how long a revocation entry must be kept. Tokens issued for longer are rejected.
    max_token_lifetime_seconds: int = Field(default=3600, ge=60, le=86_400)
    # Minimum gap between JWKS fetches forced by an unknown ``kid``. Unauthenticated callers choose the
    # ``kid``, so without this floor every forged token would trigger an outbound IdP fetch. A genuine
    # key rotation is therefore picked up at most this many seconds late.
    jwks_min_refresh_seconds: int = Field(default=30, ge=1, le=3600)
    mfa_claim: str | None = Field(default=None, pattern=r"^[A-Za-z][A-Za-z0-9_.:/-]{0,127}$")
    mfa_values: frozenset[str] = Field(default_factory=frozenset, max_length=32)
    # Tenant isolation: the verified claim naming the caller's organization. A token without
    # it is rejected unless the operator explicitly opts a single-tenant deployment into a
    # fixed organization — the organization is never guessed or taken from request data.
    organization_claim: str = Field(default="org_id", pattern=r"^[A-Za-z][A-Za-z0-9_.:/-]{0,127}$")
    default_organization_id: str | None = Field(default=None, pattern=ORGANIZATION_ID_PATTERN)

    @field_validator("issuer", "jwks_url")
    @classmethod
    def require_https(cls, value: str, info: ValidationInfo) -> str:
        """Prevent insecure metadata or key retrieval."""
        if not value.startswith("https://"):
            raise ValueError("OIDC endpoints must use HTTPS")
        # The issuer is compared exactly against the token's ``iss`` (Auth0 issues a trailing "/").
        return value if info.field_name == "issuer" else value.rstrip("/")

    @field_validator("algorithms")
    @classmethod
    def restrict_algorithms(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        """Allow only asymmetric algorithms; `none` and shared-secret confusion fail closed."""
        allowed = {"RS256", "RS384", "RS512", "ES256", "ES384", "ES512"}
        if not value or any(algorithm not in allowed for algorithm in value):
            raise ValueError("OIDC algorithms must be approved asymmetric algorithms")
        return value

    @field_validator("mfa_values")
    @classmethod
    def validate_mfa_values(cls, values: frozenset[str]) -> frozenset[str]:
        """Accept only bounded exact values from the configured IdP contract."""
        if any(not value or len(value) > 128 or value.strip() != value for value in values):
            raise ValueError("OIDC MFA values must be non-empty normalized strings")
        return values

    @model_validator(mode="after")
    def complete_mfa_contract(self) -> OidcSettings:
        """Never infer an assurance claim or its accepted values."""
        if (self.mfa_claim is None) != (not self.mfa_values):
            raise ValueError("OIDC MFA claim and accepted values must be configured together")
        return self


class OidcIdentityProvider:
    """Validate signed JWT access tokens against an allow-listed OIDC provider."""

    provider_kind = "oidc"
    deployment_capability: ClassVar[IdentityProviderCapability] = (
        IdentityProviderCapability.OIDC_VERIFIED
    )

    def __init__(self, settings: OidcSettings, client: httpx.AsyncClient | None = None) -> None:
        self._settings = settings
        self._client = client
        self._keys: dict[str, dict[str, Any]] = {}
        self._cache_deadline = 0.0
        self._last_forced = float("-inf")  # monotonic time of the latest unknown-kid forced fetch
        self._failed_until = 0.0  # a failed fetch cycle makes callers queued on the lock fail fast
        self._lock = asyncio.Lock()

    @property
    def settings(self) -> OidcSettings:
        """Expose immutable public configuration for composition-time consistency checks."""
        return self._settings

    async def authenticate(self, authorization: str | None) -> Identity:
        """Extract one bearer token without exposing it in failures."""
        if authorization is None or not authorization.startswith("Bearer "):
            raise AuthenticationError("Authentication is required")
        token = authorization.removeprefix("Bearer ")
        if not token or len(token) > 16_384:
            raise AuthenticationError("Authentication credential is invalid")
        return await self.validate_token(token)

    async def validate_token(self, token: str) -> Identity:
        """Validate signature, algorithm, kid, issuer, audience, time, and subject."""
        try:
            header = jwt.get_unverified_header(token)
            kid = header.get("kid")
            algorithm = header.get("alg")
            if not isinstance(kid, str) or not kid or algorithm not in self._settings.algorithms:
                raise AuthenticationError("Authentication credential is invalid")
            jwk = await self._key(kid)
            if jwk.get("use") not in (None, "sig") or jwk.get("alg") not in (None, algorithm):
                raise AuthenticationError("Authentication credential is invalid")
            key = jwt.PyJWK.from_dict(jwk, algorithm=algorithm).key
            claims = jwt.decode(
                token,
                key=key,
                algorithms=list(self._settings.algorithms),
                audience=self._settings.audience,
                issuer=self._settings.issuer,
                leeway=self._settings.clock_skew_seconds,
                # `nbf` is validated whenever present but not required: RFC 9068 access tokens do not carry it
                # and real IdPs (Keycloak, Auth0) omit it, so requiring it rejected every genuine token.
                options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            )
            if float(claims["exp"]) - float(claims["iat"]) > self._settings.max_token_lifetime_seconds:
                raise AuthenticationError("Authentication credential is invalid")
            return self._identity(claims, token)
        except (AuthenticationError, ExternalDependencyError):
            raise  # an IdP outage is a 503, never a failed login
        except (jwt.PyJWTError, KeyError, TypeError, ValueError, OverflowError, OSError) as error:  # huge auth_time
            raise AuthenticationError("Authentication credential is invalid") from error

    async def get_identity(self, authorization: str | None) -> Identity:
        """Alias authentication for provider-neutral callers."""
        return await self.authenticate(authorization)

    async def health_check(self) -> None:
        """Ready while unexpired keys are cached; otherwise the JWKS must be fetchable (fail closed)."""
        await self._refresh_keys()

    async def close(self) -> None:
        """Close only an injected client; per-request clients are self-managed."""
        if self._client is not None:
            await self._client.aclose()

    async def _key(self, kid: str) -> dict[str, Any]:
        if monotonic() >= self._cache_deadline or kid not in self._keys:
            await self._refresh_keys()
        key = self._keys.get(kid)
        if key is None:
            await self._refresh_keys(force=True)
            key = self._keys.get(kid)
        if key is None:
            raise AuthenticationError("Authentication credential is invalid")
        return key

    async def _refresh_keys(self, *, force: bool = False) -> None:
        async with self._lock:
            now = monotonic()
            if not force and now < self._cache_deadline and self._keys:
                return
            # Forced (unknown-kid) refreshes are rate-limited; checked under the lock so concurrent
            # callers collapse into one fetch. An empty cache is never throttled here.
            if force and self._keys and now - self._last_forced < self._settings.jwks_min_refresh_seconds:
                return
            if now < self._failed_until:
                raise DependencyUnavailableError("Identity provider is unavailable")
            if force:
                self._last_forced = now
            try:
                async for attempt in AsyncRetrying(
                    stop=stop_after_attempt(3),
                    wait=wait_exponential_jitter(initial=0.1, max=1.0),
                    retry=retry_if_exception_type((httpx.HTTPError, ValueError)),
                    reraise=True,
                ):
                    with attempt:
                        payload = await self._fetch_jwks()
                        keys = payload.get("keys")
                        if not isinstance(keys, list):
                            raise TypeError("JWKS response is invalid")
                        parsed = {
                            str(key["kid"]): key
                            for key in keys
                            if isinstance(key, dict)
                            and isinstance(key.get("kid"), str)
                            and key.get("use") in (None, "sig")
                        }
                        if not parsed:
                            raise ValueError("JWKS contains no usable keys")
                self._keys = parsed
                self._cache_deadline = monotonic() + self._settings.jwks_cache_seconds
            except (httpx.HTTPError, TypeError, ValueError) as error:
                self._failed_until = monotonic() + _FAILED_REFRESH_BACKOFF_SECONDS
                raise DependencyUnavailableError("Identity provider is unavailable") from error

    async def _fetch_jwks(self) -> dict[str, Any]:
        if self._client is not None:
            response = await self._client.get(self._settings.jwks_url)
        else:
            async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
                response = await client.get(self._settings.jwks_url)
        response.raise_for_status()
        payload = response.json()
        if not isinstance(payload, dict):
            raise TypeError("JWKS response is invalid")
        return payload

    def _identity(self, claims: dict[str, Any], token: str) -> Identity:
        if not isinstance(claims.get("sub"), str):
            raise AuthenticationError("Authentication credential is invalid")
        raw_roles = claims.get("roles", claims.get("role", []))
        if isinstance(raw_roles, str):
            raw_roles = [raw_roles]
        if not isinstance(raw_roles, list):
            raise AuthenticationError("Authentication credential is invalid")
        roles = frozenset(ApiRole(role) for role in raw_roles if role in {item.value for item in ApiRole})
        if not roles:
            raise AuthenticationError("Authentication credential is invalid")
        organization_id = self._organization(claims)
        mfa = self._mfa_satisfied(claims)
        auth_time = claims.get("auth_time", claims["iat"])
        return Identity(
            subject=str(claims["sub"]),
            issuer=self._settings.issuer,
            organization_id=organization_id,
            roles=roles,
            permissions=permissions_for_roles(roles),
            authentication=AuthenticationContext(
                method=AuthenticationMethod.OIDC,
                strength=AuthenticationStrength.MFA if mfa else AuthenticationStrength.STANDARD,
                authenticated_at=datetime.fromtimestamp(float(auth_time), tz=UTC),
                mfa_satisfied=mfa,
            ),
            # ``jti`` when the IdP issues one, else a SHA-256 fingerprint (never the token itself) so
            # logout can still revoke it.
            token_id=(
                str(claims["jti"])
                if claims.get("jti") is not None
                else "sha256:" + hashlib.sha256(token.encode("utf-8")).hexdigest()
            ),
            session_id=str(claims["sid"]) if claims.get("sid") is not None else None,
        )

    def _organization(self, claims: dict[str, Any]) -> str:
        """Return the verified organization claim, or fail closed when it is absent/invalid."""
        value = claims.get(self._settings.organization_claim)
        if value is None:
            if self._settings.default_organization_id is not None:
                return self._settings.default_organization_id
            raise AuthenticationError("Authentication credential is invalid")
        if not isinstance(value, str) or re.fullmatch(ORGANIZATION_ID_PATTERN, value) is None:
            raise AuthenticationError("Authentication credential is invalid")
        return value

    def _mfa_satisfied(self, claims: dict[str, Any]) -> bool:
        """Derive MFA only from a verified claim explicitly configured by the operator."""
        claim_name = self._settings.mfa_claim
        if claim_name is None or not self._settings.mfa_values:
            return False
        value = claims.get(claim_name)
        if isinstance(value, str):
            candidates = (value,)
        elif isinstance(value, list) and all(isinstance(item, str) for item in value):
            candidates = tuple(value)
        else:
            return False
        return any(candidate in self._settings.mfa_values for candidate in candidates)
