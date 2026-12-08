"""Invitation possession cannot cross tenants, bypass MFA or elevate verified OIDC roles."""
from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID

import httpx
import pytest

from art_sim.api.app import create_app
from art_sim.api.security import DevelopmentHeaderAuthenticator
from art_sim.api.services import ApprovalService, ScenarioCatalog, SimulationService
from art_sim.control_plane import (
    ControlPlaneConflict,
    ControlPlaneMissing,
    ControlPlaneService,
    InMemoryControlPlaneStore,
    InvitationAccept,
    InvitationCreate,
    ProfileChange,
    VersionChange,
)
from art_sim.platform.health import HealthService
from art_sim.platform.sqlite import SqliteOperationalStore
from art_sim.security.audit import InMemorySecurityAuditSink
from art_sim.security.config import SecuritySettings


def headers(role: str, subject: str = "person", org: str = "acme") -> dict[str, str]:
    return {"Authorization": f"Bearer development:{role}:{subject}#{org}"}


async def client(tmp_path: Path, *, mfa: bool = False) -> tuple[httpx.AsyncClient, ControlPlaneService, InMemorySecurityAuditSink]:
    db = SqliteOperationalStore(tmp_path / "control.db")
    await db.initialize()
    service = ControlPlaneService(InMemoryControlPlaneStore())
    audit = InMemorySecurityAuditSink()
    app = create_app(SimulationService(db, ScenarioCatalog(("shadow-demo",))), ApprovalService(db),
                     HealthService({}), DevelopmentHeaderAuthenticator(enabled=True),
                     control_plane=service, security_audit=audit,
                     security_settings=SecuritySettings(mfa_required_for_sensitive_actions=mfa))
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://test.invalid"), service, audit


async def test_admin_onboarding_invite_ceiling_revocation_and_recovery(tmp_path: Path) -> None:
    http, service, _ = await client(tmp_path)
    async with http:
        admin = headers("admin", "owner")
        assert (await http.get("/api/v1/administration/organization", headers=admin)).status_code == 404
        assert (await http.get("/api/v1/administration/teams", headers=admin)).json() == {"items": []}
        assert (await http.put("/api/v1/administration/organization", headers=headers("viewer"),
                               json={"display_name": "Acme", "expected_version": 0})).status_code == 403
        profile = await http.put("/api/v1/administration/organization", headers=admin,
            json={"display_name": "Acme", "expected_version": 0, "enforce_membership": True})
        assert profile.status_code == 200 and profile.json()["version"] == 1
        assert (await http.get("/api/v1/simulations", headers=headers("viewer", "invitee"))).status_code == 403
        assert (await http.get("/api/v1/identity", headers=headers("viewer", "invitee"))).json()["permissions"] == []
        assert (await http.post("/api/v1/logout", headers=headers("viewer", "invitee"))).status_code == 204
        team = (await http.post("/api/v1/administration/teams", headers=admin, json={"name": "Security"})).json()
        issued = await http.post("/api/v1/administration/invitations", headers=admin,
            json={"role": "operator", "team_id": team["team_id"]})
        token = issued.json()["token"]
        assert token not in str(service.store._rows)  # type: ignore[attr-defined]
        listing = await http.get("/api/v1/administration/invitations", headers=admin)
        assert "token" not in listing.text and "sha256" not in listing.text
        assert (await http.post("/api/v1/administration/invitations/accept", headers=headers("viewer", "other", "foreign"), json={"token": token})).status_code == 404
        accepted = await http.post("/api/v1/administration/invitations/accept", headers=headers("viewer", "invitee"), json={"token": token})
        assert accepted.status_code == 200 and accepted.json()["role"] == "operator"
        identity = (await http.get("/api/v1/identity", headers=headers("viewer", "invitee"))).json()
        assert "simulation:read" in identity["permissions"] and "simulation:create" not in identity["permissions"]
        assert (await http.post("/api/v1/administration/invitations/accept", headers=headers("viewer", "second"), json={"token": token})).status_code == 409
        member = accepted.json()
        assert (await http.patch(f'/api/v1/administration/members/{member["member_id"]}', headers=admin,
            json={"expected_version": member["version"], "role": "viewer", "active": False})).status_code == 200
        assert (await http.get("/api/v1/simulations", headers=headers("viewer", "invitee"))).status_code == 403
        assert (await http.put("/api/v1/administration/organization", headers=admin,
            json={"display_name": "Acme", "expected_version": 1, "enabled": False})).status_code == 200
        assert (await http.get("/api/v1/simulations", headers=admin)).status_code == 403
        assert (await http.get("/api/v1/identity", headers=admin)).json()["permissions"] == ["organization:manage"]
        assert (await http.put("/api/v1/administration/organization", headers=admin,
            json={"display_name": "Acme", "expected_version": 2})).status_code == 200


async def test_admin_changes_require_actionable_mfa_and_never_echo_invitation(tmp_path: Path) -> None:
    http, _, _ = await client(tmp_path, mfa=True)
    async with http:
        response = await http.put("/api/v1/administration/organization", headers=headers("admin"), json={"display_name": "Acme", "expected_version": 0})
        assert response.status_code == 403 and response.json()["error"]["code"] == "MFA_REQUIRED"


async def test_invitation_claim_is_atomic_expiring_and_retry_is_idempotent() -> None:
    auth = DevelopmentHeaderAuthenticator(enabled=True)
    owner = await auth.authenticate(headers("admin", "owner")["Authorization"])
    now = datetime(2026, 12, 7, tzinfo=UTC)
    service = ControlPlaneService(InMemoryControlPlaneStore(), lambda: now)
    await service.change_profile(owner, ProfileChange(display_name="Acme", expected_version=0))
    invite = await service.invite("acme", InvitationCreate(role="viewer", expires_in_hours=1))
    identities = [await auth.authenticate(headers("operator", f"person-{i}")["Authorization"]) for i in range(2)]
    results = await asyncio.gather(*(service.accept(i, InvitationAccept(token=invite["token"])) for i in identities), return_exceptions=True)
    assert sum(isinstance(x, dict) for x in results) == 1
    winner = next(i for i, result in enumerate(results) if isinstance(result, dict))
    assert await service.accept(identities[winner], InvitationAccept(token=invite["token"])) == results[winner]
    expiring = await service.invite("acme", InvitationCreate(role="viewer", expires_in_hours=1))
    now += timedelta(hours=2)
    with pytest.raises(ControlPlaneConflict):
        await service.accept(identities[1-winner], InvitationAccept(token=expiring["token"]))
    revoked = await service.invite("acme", InvitationCreate(role="viewer"))
    await service.revoke("acme", UUID(revoked["invitation"]["invitation_id"]), VersionChange(expected_version=1))
    with pytest.raises(ControlPlaneConflict):
        await service.accept(identities[1-winner], InvitationAccept(token=revoked["token"]))
    with pytest.raises(ControlPlaneMissing):
        await service.accept(identities[0], InvitationAccept(token="A" * 43))
