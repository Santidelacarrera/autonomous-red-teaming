"""Provider-neutral authenticated identity and authentication contracts."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import ClassVar, Protocol

from pydantic import BaseModel, ConfigDict, Field

# Single-tenant deployments run entirely inside this organization. Multi-tenant deployments
# must carry an explicit organization in every verified credential (see OidcSettings).
DEFAULT_ORGANIZATION_ID = "default"
ORGANIZATION_ID_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"


class ApiRole(StrEnum):
    """Stable platform roles mapped to permissions by one central policy."""

    VIEWER = "viewer"
    OPERATOR = "operator"
    ADMIN = "admin"
    # Integration identity: can submit structured telemetry only, never read tenant data or act.
    COLLECTOR = "collector"
    # Operator of the platform itself (not of a tenant): reads platform-level reports. Only honoured
    # for the configured platform organization (see SecuritySettings.platform_organization_id).
    PLATFORM_ADMIN = "platform_admin"


class AuthenticationMethod(StrEnum):
    """Authentication mechanisms understood by the security boundary."""

    DEVELOPMENT = "development"
    OIDC = "oidc"


class AuthenticationStrength(StrEnum):
    """Authentication assurance available for step-up decisions."""

    STANDARD = "standard"
    MFA = "mfa"


class IdentityProviderCapability(StrEnum):
    """Verification capability declared by an identity adapter."""

    DEVELOPMENT = "development"
    OIDC_VERIFIED = "oidc_verified"


class AuthenticationContext(BaseModel):
    """Non-secret assurance context supplied by a verified identity provider."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    method: AuthenticationMethod
    strength: AuthenticationStrength = AuthenticationStrength.STANDARD
    authenticated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    mfa_satisfied: bool = False


class Identity(BaseModel):
    """Verified caller identity containing no credentials or raw access token."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    subject: str = Field(min_length=1, max_length=128)
    issuer: str = Field(min_length=1, max_length=512)
    organization_id: str = Field(default=DEFAULT_ORGANIZATION_ID, pattern=ORGANIZATION_ID_PATTERN)
    roles: frozenset[ApiRole] = Field(min_length=1)
    permissions: frozenset[str]
    authentication: AuthenticationContext
    token_id: str | None = Field(default=None, max_length=128)
    session_id: str | None = Field(default=None, max_length=128)

    @property
    def primary_role(self) -> ApiRole:
        """Return the highest-privilege role for presentation only."""
        for role in (ApiRole.PLATFORM_ADMIN, ApiRole.ADMIN, ApiRole.OPERATOR, ApiRole.VIEWER, ApiRole.COLLECTOR):
            if role in self.roles:
                return role
        raise ValueError("Identity has no supported role")


class IdentityProvider(Protocol):
    """Authenticate a bearer credential through an injected provider."""

    provider_kind: str
    deployment_capability: ClassVar[IdentityProviderCapability]

    async def authenticate(self, authorization: str | None) -> Identity: ...

    async def validate_token(self, token: str) -> Identity: ...

    async def get_identity(self, authorization: str | None) -> Identity: ...

    async def health_check(self) -> None:
        """Verify public identity metadata/key availability without a caller token."""

    async def close(self) -> None:
        """Release identity-provider client resources."""


Authenticator = IdentityProvider
Principal = Identity
