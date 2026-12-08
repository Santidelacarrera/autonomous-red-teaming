"""Tenant administration that can restrict, but never elevate, verified OIDC permissions."""
from __future__ import annotations

import asyncio
import copy
import hashlib
import secrets
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any, Literal, Protocol, TypeVar
from uuid import NAMESPACE_URL, UUID, uuid4, uuid5

from pydantic import BaseModel, ConfigDict, Field, field_validator

from art_sim.domain.exceptions import AuthorizationError
from art_sim.security.identity import ApiRole, Principal
from art_sim.security.permissions import Permission, permissions_for_roles

T = TypeVar("T")
Rows = dict[tuple[str, str], dict[str, Any]]
PROFILE_ID = str(uuid5(NAMESPACE_URL, "art-control-plane-profile-v1"))


class ControlPlaneConflict(Exception):
    pass


class ControlPlaneMissing(Exception):
    pass


class ControlPlaneCapacity(Exception):
    pass


class ControlPlaneStoreError(Exception):
    pass


class _Input(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ProfileChange(_Input):
    display_name: str = Field(min_length=1, max_length=120)
    expected_version: int = Field(strict=True, ge=0, le=2**31 - 1)
    enabled: bool = Field(default=True, strict=True)
    enforce_membership: bool = Field(default=False, strict=True)

    @field_validator("display_name")
    @classmethod
    def clean(cls, value: str) -> str:
        if not value.strip() or any(ord(c) < 32 for c in value):
            raise ValueError("Nonblank display name required")
        return value.strip()


class TeamCreate(_Input):
    name: str = Field(min_length=1, max_length=120)

    @field_validator("name")
    @classmethod
    def clean(cls, value: str) -> str:
        return ProfileChange.clean(value)


class InvitationCreate(_Input):
    role: Literal["viewer", "operator"]
    team_id: UUID | None = None
    expires_in_hours: int = Field(default=24, strict=True, ge=1, le=168)


class VersionChange(_Input):
    expected_version: int = Field(strict=True, ge=1, le=2**31 - 1)


class MemberChange(VersionChange):
    active: bool = Field(strict=True)
    role: Literal["viewer", "operator"]


class InvitationAccept(_Input):
    token: str = Field(pattern=r"^[A-Za-z0-9_-]{43}$")


class ControlPlaneStore(Protocol):
    durable: bool
    async def load(self, org: str, kind: str, entity_id: str) -> dict[str, Any] | None: ...
    async def listing(self, org: str, kind: str) -> list[dict[str, Any]]: ...
    async def mutate(self, org: str, operation: Callable[[Rows], T]) -> T: ...


class InMemoryControlPlaneStore:
    durable = False

    def __init__(self) -> None:
        self._rows: dict[str, Rows] = {}
        self._lock = asyncio.Lock()

    async def load(self, org: str, kind: str, entity_id: str) -> dict[str, Any] | None:
        async with self._lock:
            return copy.deepcopy(self._rows.get(org, {}).get((kind, entity_id)))

    async def listing(self, org: str, kind: str) -> list[dict[str, Any]]:
        async with self._lock:
            return copy.deepcopy([v for (k, _), v in self._rows.get(org, {}).items() if k == kind])

    async def mutate(self, org: str, operation: Callable[[Rows], T]) -> T:
        async with self._lock:
            rows = copy.deepcopy(self._rows.get(org, {}))
            result = operation(rows)
            self._rows[org] = rows
            return copy.deepcopy(result)


def _member_id(identity: Principal) -> str:
    return str(uuid5(NAMESPACE_URL, identity.organization_id + "\0" + identity.issuer + "\0" + identity.subject))


def _public(row: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in row.items() if k not in {"token_sha256", "subject_hash", "accepted_by"}}


class ControlPlaneService:
    def __init__(self, store: ControlPlaneStore, clock: Callable[[], datetime] = lambda: datetime.now(UTC)) -> None:
        self.store, self.clock = store, clock

    @property
    def durable(self) -> bool:
        return self.store.durable

    async def profile(self, org: str) -> dict[str, Any]:
        row = await self.store.load(org, "organization", PROFILE_ID)
        if row is None:
            raise ControlPlaneMissing
        return _public(row)

    async def change_profile(self, identity: Principal, change: ProfileChange) -> dict[str, Any]:
        if Permission.ORGANIZATION_MANAGE.value not in identity.permissions:
            raise AuthorizationError("Organization administration is required")
        def operation(rows: Rows) -> dict[str, Any]:
            old = rows.get(("organization", PROFILE_ID))
            if (old["version"] if old else 0) != change.expected_version:
                raise ControlPlaneConflict
            row = {"organization_id": identity.organization_id, "display_name": change.display_name,
                   "enabled": change.enabled, "enforce_membership": change.enforce_membership,
                   "version": change.expected_version + 1}
            rows["organization", PROFILE_ID] = row
            if old is None:
                member_id = _member_id(identity)
                rows["member", member_id] = {"member_id": member_id, "subject": identity.subject,
                    "subject_hash": member_id, "role": "admin", "team_id": None, "active": True, "version": 1}
            return row
        return await self.store.mutate(identity.organization_id, operation)

    async def teams(self, org: str) -> dict[str, object]:
        return {"items": await self.store.listing(org, "team")}

    async def create_team(self, org: str, change: TeamCreate) -> dict[str, Any]:
        def operation(rows: Rows) -> dict[str, Any]:
            if sum(k == "team" for k, _ in rows) >= 100:
                raise ControlPlaneCapacity
            if any(k == "team" and v["name"].casefold() == change.name.casefold() for (k, _), v in rows.items()):
                raise ControlPlaneConflict
            key = str(uuid4());row = {"team_id": key, "name": change.name, "version": 1}
            rows["team", key] = row
            return row
        return await self.store.mutate(org, operation)

    async def invitations(self, org: str) -> dict[str, object]:
        items = []
        for row in await self.store.listing(org, "invitation"):
            public = _public(row)
            if row["status"] == "pending" and datetime.fromisoformat(row["expires_at"]) <= self.clock():
                public["status"] = "expired"
            items.append(public)
        return {"items": items}

    async def invite(self, org: str, change: InvitationCreate) -> dict[str, Any]:
        token = secrets.token_urlsafe(32)
        digest = hashlib.sha256((org + "\0" + token).encode()).hexdigest()
        def operation(rows: Rows) -> dict[str, Any]:
            if change.team_id is not None and ("team", str(change.team_id)) not in rows:
                raise ControlPlaneMissing
            if sum(k == "invitation" for k, _ in rows) >= 2000:
                raise ControlPlaneCapacity
            key = str(uuid4());row = {"invitation_id": key, "role": change.role,
                "team_id": str(change.team_id) if change.team_id else None,
                "expires_at": (self.clock() + timedelta(hours=change.expires_in_hours)).isoformat(),
                "status": "pending", "version": 1, "token_sha256": digest}
            rows["invitation", key] = row
            return {"invitation": _public(row), "token": token}
        return await self.store.mutate(org, operation)

    async def revoke(self, org: str, key: UUID, change: VersionChange) -> dict[str, Any]:
        def operation(rows: Rows) -> dict[str, Any]:
            row = rows.get(("invitation", str(key)))
            if row is None:
                raise ControlPlaneMissing
            if row["version"] != change.expected_version or row["status"] != "pending":
                raise ControlPlaneConflict
            row.update(status="revoked", version=row["version"] + 1)
            return _public(row)
        return await self.store.mutate(org, operation)

    async def accept(self, identity: Principal, change: InvitationAccept) -> dict[str, Any]:
        digest = hashlib.sha256((identity.organization_id + "\0" + change.token).encode()).hexdigest()
        member_id = _member_id(identity)
        def operation(rows: Rows) -> dict[str, Any]:
            profile = rows.get(("organization", PROFILE_ID))
            if profile is not None and not profile["enabled"]:
                raise ControlPlaneConflict
            row = next((v for (k, _), v in rows.items() if k == "invitation" and secrets.compare_digest(v["token_sha256"], digest)), None)
            if row is None:
                raise ControlPlaneMissing
            old = rows.get(("member", member_id))
            if row["status"] == "accepted" and row.get("accepted_by") == member_id and old is not None:
                return _public(old)
            if row["status"] != "pending" or datetime.fromisoformat(row["expires_at"]) <= self.clock() or old and old["role"] == "admin":
                raise ControlPlaneConflict
            if old is None and sum(k == "member" for k, _ in rows) >= 500:
                raise ControlPlaneCapacity
            member = {"member_id": member_id, "subject": identity.subject, "subject_hash": member_id,
                      "role": row["role"], "team_id": row["team_id"], "active": True,
                      "version": old["version"] + 1 if old else 1}
            rows["member", member_id] = member
            row.update(status="accepted", accepted_by=member_id, version=row["version"] + 1)
            return _public(member)
        return await self.store.mutate(identity.organization_id, operation)

    async def members(self, org: str) -> dict[str, object]:
        return {"items": [_public(row) for row in await self.store.listing(org, "member")]}

    async def change_member(self, org: str, key: UUID, change: MemberChange) -> dict[str, Any]:
        def operation(rows: Rows) -> dict[str, Any]:
            row = rows.get(("member", str(key)))
            if row is None:
                raise ControlPlaneMissing
            if row["role"] == "admin" or row["version"] != change.expected_version:
                raise ControlPlaneConflict
            row.update(role=change.role, active=change.active, version=row["version"] + 1)
            return _public(row)
        return await self.store.mutate(org, operation)

    async def attenuate(self, identity: Principal) -> Principal:
        profile = await self.store.load(identity.organization_id, "organization", PROFILE_ID)
        if profile is None:
            return identity
        if not profile["enabled"]:
            raise AuthorizationError("Organization is disabled")
        if not profile["enforce_membership"]:
            return identity
        member = await self.store.load(identity.organization_id, "member", _member_id(identity))
        if member is None or not member["active"]:
            raise AuthorizationError("Membership is required")
        ceiling = permissions_for_roles(frozenset({ApiRole(member["role"])}))
        return identity.model_copy(update={"permissions": identity.permissions & ceiling})
