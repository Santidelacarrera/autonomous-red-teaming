"""Audit findings M1 and M2.

M1: the container image must never start the development composition by default.
M2: the platform-level compliance report is for platform operators only, never for a tenant admin.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from art_sim.api.app import create_app
from art_sim.api.security import DevelopmentHeaderAuthenticator
from art_sim.api.services import (
    ApprovalService,
    ComplianceService,
    ScenarioCatalog,
    SimulationService,
)
from art_sim.compliance import ComplianceEngine, FilesystemInspector
from art_sim.platform.health import HealthService
from art_sim.platform.sqlite import SqliteOperationalStore
from art_sim.security.audit import InMemorySecurityAuditSink
from art_sim.security.config import SecuritySettings
from art_sim.security.identity import ApiRole
from art_sim.security.permissions import ROLE_PERMISSIONS, Permission
from art_sim.worker.fixtures import shadow_scenario_catalog

REPO = Path(__file__).resolve().parents[2]
PLATFORM = {"Authorization": "Bearer development:platform_admin:ops#platform"}
PLATFORM_IN_TENANT = {"Authorization": "Bearer development:platform_admin:sneaky#tenant-a"}
TENANT_ADMIN = {"Authorization": "Bearer development:admin:root#tenant-a"}
PLATFORM_ADMIN_IN_PLATFORM_ORG_AS_ADMIN = {"Authorization": "Bearer development:admin:root#platform"}
TENANT_B_USER = {"Authorization": "Bearer development:operator:carol#tenant-b"}


async def _healthy() -> None:
    """Deterministic readiness dependency."""


async def _client(tmp_path: Path, platform_org: str | None) -> TestClient:
    store = SqliteOperationalStore(tmp_path / "m.sqlite3")
    await store.initialize()
    scenarios = shadow_scenario_catalog()
    return TestClient(
        create_app(
            SimulationService(store, ScenarioCatalog(tuple(s.scenario_id for s in scenarios))),
            ApprovalService(store),
            HealthService({"store": _healthy}),
            DevelopmentHeaderAuthenticator(enabled=True),
            security_settings=SecuritySettings(platform_organization_id=platform_org),
            security_audit=InMemorySecurityAuditSink(),
            compliance_service=ComplianceService(ComplianceEngine(FilesystemInspector(REPO))),
        )
    )


# ------------------------------------------------------------------------------------ M2
def test_permission_matrix_separates_platform_from_tenant_roles() -> None:
    assert Permission.COMPLIANCE_READ not in ROLE_PERMISSIONS[ApiRole.ADMIN]
    assert Permission.COMPLIANCE_READ not in ROLE_PERMISSIONS[ApiRole.OPERATOR]
    assert Permission.COMPLIANCE_READ not in ROLE_PERMISSIONS[ApiRole.VIEWER]
    assert ROLE_PERMISSIONS[ApiRole.PLATFORM_ADMIN] == {Permission.SIMULATION_READ, Permission.COMPLIANCE_READ}
    # the platform role carries no tenant-administration capability at all
    tenant_admin_only = ROLE_PERMISSIONS[ApiRole.ADMIN] - ROLE_PERMISSIONS[ApiRole.VIEWER]
    assert not (tenant_admin_only & ROLE_PERMISSIONS[ApiRole.PLATFORM_ADMIN])


async def test_only_a_platform_admin_of_the_platform_organization_reads_the_report(tmp_path: Path) -> None:
    client = await _client(tmp_path, "platform")
    url = "/api/v1/compliance/report?framework=cis-v8"
    assert client.get(url, headers=PLATFORM).status_code == 200
    assert client.get(url, headers=TENANT_ADMIN).status_code == 403  # the audit finding M2
    assert client.get(url, headers=PLATFORM_ADMIN_IN_PLATFORM_ORG_AS_ADMIN).status_code == 403  # tenant role, right org
    # the role claim alone is not enough: it must be held inside the platform organization
    assert client.get(url, headers=PLATFORM_IN_TENANT).status_code == 403


async def test_without_a_configured_platform_organization_nobody_reads_the_report(tmp_path: Path) -> None:
    client = await _client(tmp_path, None)
    for headers in (PLATFORM, PLATFORM_IN_TENANT, TENANT_ADMIN):
        assert client.get("/api/v1/compliance/report", headers=headers).status_code == 403


async def test_denied_report_attempts_are_audited_under_the_caller(tmp_path: Path) -> None:
    client = await _client(tmp_path, "platform")
    client.get("/api/v1/compliance/report", headers=TENANT_ADMIN)
    events = client.get("/api/v1/security/status", headers=TENANT_ADMIN).json()["recent_events"]
    assert any(e["event_type"] == "authorization.denied" and e["subject"] == "root" for e in events)


async def test_platform_admin_gets_no_access_to_tenant_runs_or_tenant_admin_views(tmp_path: Path) -> None:
    client = await _client(tmp_path, "platform")
    run_id = client.post(
        "/api/v1/simulations", headers=TENANT_B_USER, json={"scenario_id": "shadow-demo"}
    ).json()["run_id"]
    assert client.get(f"/api/v1/simulations/{run_id}", headers=PLATFORM).status_code == 404  # tenant mediation holds
    assert client.get("/api/v1/security/status", headers=PLATFORM).status_code == 403
    assert client.get("/api/v1/billing/usage", headers=PLATFORM).status_code == 403
    assert client.post(
        "/api/v1/simulations", headers=PLATFORM, json={"scenario_id": "shadow-demo"}
    ).status_code == 403


# ------------------------------------------------------------------------------------ M1
def _final_cmd(dockerfile: str) -> str:
    cmds: list[str] = re.findall(r"^CMD\s+(.+)$", dockerfile, flags=re.MULTILINE)
    assert cmds, "Dockerfile defines no CMD"
    return cmds[-1]


def test_image_default_command_is_the_fail_closed_production_entrypoint() -> None:
    cmd = _final_cmd((REPO / "Dockerfile").read_text(encoding="utf-8"))
    assert "art_sim.api.serve" in cmd
    assert "api.main" not in cmd and "uvicorn" not in cmd  # never the development composition by default


def test_development_composition_is_requested_explicitly_and_only_for_local_use() -> None:
    text = (REPO / "docker-compose.yml").read_text(encoding="utf-8")
    assert re.search(r'^\s*command:\s*\[.*art_sim\.api\.main:app', text, flags=re.MULTILINE)
    assert re.search(r"^\s*ART_ENV:\s*development\s*$", text, flags=re.MULTILINE)
    ports = re.findall(r'^\s*-\s*"([^"]*:\d+:\d+)"\s*$', text, flags=re.MULTILINE)
    assert ports and all(port.startswith("127.0.0.1:") for port in ports)  # loopback only


@pytest.mark.parametrize(
    "path",
    ["docker-compose.prod.yml", "deploy/helm/art-sim/templates/deployment.yaml"],
)
def test_production_deployments_run_the_production_entrypoint(path: str) -> None:
    text = (REPO / path).read_text(encoding="utf-8")
    assert "art_sim.api.serve" in text
    assert "art_sim.api.main" not in text
