"""ATT&CK catalog: strict STIX parsing, validated atomic publication, API and mesh-report mapping.

The bundle below is a SYNTHETIC fixture shaped like the official ``enterprise-attack.json``
(verified against the real v20.1 file); it is not MITRE data.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from art_sim.api.app import create_app
from art_sim.api.security import DevelopmentHeaderAuthenticator
from art_sim.api.services import ApprovalService, ScenarioCatalog, SimulationService
from art_sim.intel.attack_catalog import (
    NORMALIZED_FILENAME,
    AttackCatalogError,
    FileAttackSource,
    parse_attack_stix,
)
from art_sim.intel.attack_fetch import fetch_attack_catalog
from art_sim.inventory.fetch import FetchError
from art_sim.mesh.lab import LAB_ASSET, LAB_ATTACK_MAP, lab_orchestrator
from art_sim.mesh.service import MeshService
from art_sim.mesh.store import InMemoryMeshStore
from art_sim.platform.health import HealthService
from art_sim.platform.sqlite import SqliteOperationalStore
from art_sim.worker.fixtures import shadow_scenario_catalog

URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
NOW = datetime(2026, 11, 26, 12, 0, tzinfo=UTC)
VIEWER = {"Authorization": "Bearer development:viewer:vera#org-a"}
OPERATOR = {"Authorization": "Bearer development:operator:alice#org-a"}


def technique(number: int, **extra: Any) -> dict[str, Any]:
    tid = f"T{number:04d}"
    return {
        "type": "attack-pattern", "name": f"Synthetic technique {tid}", "description": "x" * 700,
        "external_references": [{"source_name": "mitre-attack", "external_id": tid, "url": f"https://attack.mitre.org/techniques/{tid}"}],
        "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "collection"}],
        "x_mitre_platforms": ["IaaS"], "x_mitre_is_subtechnique": False, "x_mitre_deprecated": False, **extra,
    }


def bundle(count: int = 120, version: str | None = "99.1") -> bytes:
    objects: list[dict[str, Any]] = [technique(2000 + i) for i in range(count)]
    objects += [technique(1530, name="Data from Cloud Storage"), technique(1040, name="Network Sniffing")]
    objects.append(technique(9000, revoked=True))  # revoked: must be dropped
    objects.append({"type": "attack-pattern", "name": "no mitre id", "external_references": [{"source_name": "other", "external_id": "X1"}]})
    if version is not None:
        objects.append({"type": "x-mitre-collection", "x_mitre_version": version, "name": "Enterprise ATT&CK"})
    return json.dumps({"type": "bundle", "objects": objects}).encode()


# --- parser ----------------------------------------------------------------------------------
def test_parser_keeps_active_techniques_with_provenance() -> None:
    catalog = parse_attack_stix(bundle(), source_url=URL, now=NOW)
    assert catalog.version == "99.1" and len(catalog.techniques) == 122
    assert catalog.get("T9000") is None  # revoked
    t = catalog.get("T1530")
    assert t is not None and t.name == "Data from Cloud Storage" and t.tactics == ("collection",)
    assert t.url == "https://attack.mitre.org/techniques/T1530" and len(t.description) <= 503
    assert len(catalog.source_sha256) == 64 and catalog.built_at == NOW


@pytest.mark.parametrize(
    "raw",
    [b"not json", b"[]", b'{"type": "bundle", "objects": "x"}', bundle(version=None), bundle(count=5)],
    ids=["garbage", "wrong-shape", "objects-not-list", "no-version", "too-small"],
)
def test_parser_rejects_malformed_or_suspicious_bundles(raw: bytes) -> None:
    with pytest.raises(AttackCatalogError):
        parse_attack_stix(raw, source_url=URL)


def test_two_collection_versions_are_ambiguous_and_rejected() -> None:
    data = json.loads(bundle())
    data["objects"].append({"type": "x-mitre-collection", "x_mitre_version": "1.0"})
    with pytest.raises(AttackCatalogError):
        parse_attack_stix(json.dumps(data).encode(), source_url=URL)


# --- validated, atomic publication ---------------------------------------------------------------
def _client(handler: Any) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_fetch_publishes_a_verified_catalog(tmp_path: Path) -> None:
    raw = bundle()
    result = fetch_attack_catalog(tmp_path, client=_client(lambda _r: httpx.Response(200, content=raw)))
    assert result.version == "99.1" and result.techniques == 122
    source = FileAttackSource(tmp_path)
    status = source.status(NOW + timedelta(days=3))
    assert status.available and status.version == "99.1" and status.source_sha256 == result.source_sha256
    technique_found = source.technique("T1040")
    assert technique_found is not None and technique_found.name == "Network Sniffing"


def test_invalid_download_keeps_the_previous_good_catalog(tmp_path: Path) -> None:
    fetch_attack_catalog(tmp_path, client=_client(lambda _r: httpx.Response(200, content=bundle(version="1.0"))))
    before = (tmp_path / NORMALIZED_FILENAME).read_bytes()
    with pytest.raises(FetchError):
        fetch_attack_catalog(tmp_path, client=_client(lambda _r: httpx.Response(200, content=b'{"type": "bundle", "objects": []}')))
    assert (tmp_path / NORMALIZED_FILENAME).read_bytes() == before
    assert not list(tmp_path.glob(".*.tmp"))


def test_fetch_refuses_foreign_hosts_http_and_redirects_off_the_allowlist(tmp_path: Path) -> None:
    ok = _client(lambda _r: httpx.Response(200, content=bundle()))
    with pytest.raises(FetchError):
        fetch_attack_catalog(tmp_path, client=ok, url="https://evil.example/enterprise-attack.json")
    with pytest.raises(FetchError):
        fetch_attack_catalog(tmp_path, client=ok, url="http://raw.githubusercontent.com/x.json")
    redirect = _client(lambda _r: httpx.Response(302, headers={"location": "https://evil.example/a.json"}))
    with pytest.raises(FetchError):
        fetch_attack_catalog(tmp_path, client=redirect)
    assert not (tmp_path / NORMALIZED_FILENAME).exists()


def test_source_survives_a_corrupted_replacement_and_reports_it(tmp_path: Path) -> None:
    fetch_attack_catalog(tmp_path, client=_client(lambda _r: httpx.Response(200, content=bundle())))
    source = FileAttackSource(tmp_path)
    assert source.status().available
    path = tmp_path / NORMALIZED_FILENAME
    path.write_text("{corrupt", encoding="utf-8")
    path.touch()
    status = source.status()
    assert status.available and status.error is not None  # keeps serving the last good copy, says so


def test_empty_directory_is_reported_as_unavailable(tmp_path: Path) -> None:
    status = FileAttackSource(tmp_path / "missing").status()
    assert status.available is False and status.version is None


# --- API and mesh report -----------------------------------------------------------------------------
async def _app(tmp_path: Path, *, with_catalog: bool) -> TestClient:
    intel = tmp_path / "intel"
    if with_catalog:
        fetch_attack_catalog(intel, client=_client(lambda _r: httpx.Response(200, content=bundle())))
    source = FileAttackSource(intel)
    store = SqliteOperationalStore(tmp_path / "attack.sqlite3")
    await store.initialize()
    scenarios = shadow_scenario_catalog()
    mesh = MeshService(InMemoryMeshStore(), lab_orchestrator, "lab-fixture", source, LAB_ATTACK_MAP)
    app = create_app(
        SimulationService(store, ScenarioCatalog(tuple(s.scenario_id for s in scenarios))),
        ApprovalService(store),
        HealthService({}),
        DevelopmentHeaderAuthenticator(enabled=True),
        mesh_service=mesh,
        attack_source=source,
    )
    return TestClient(app)


async def test_catalog_and_technique_endpoints_are_honest(tmp_path: Path) -> None:
    client = await _app(tmp_path, with_catalog=True)
    status = client.get("/api/v1/attack/catalog", headers=VIEWER).json()
    assert status["available"] is True and status["version"] == "99.1" and status["techniques"] == 122
    assert status["source_url"] == URL and len(status["source_sha256"]) == 64
    found = client.get("/api/v1/attack/techniques/T1530", headers=VIEWER)
    assert found.status_code == 200 and found.json()["name"] == "Data from Cloud Storage"
    assert found.json()["catalog_version"] == "99.1"
    assert client.get("/api/v1/attack/techniques/T9999", headers=VIEWER).status_code == 404
    assert client.get("/api/v1/attack/techniques/not-an-id", headers=VIEWER).status_code == 422
    assert client.get("/api/v1/attack/catalog").status_code == 401


async def test_without_a_catalog_nothing_is_invented(tmp_path: Path) -> None:
    client = await _app(tmp_path, with_catalog=False)
    assert client.get("/api/v1/attack/catalog", headers=VIEWER).json()["available"] is False
    assert client.get("/api/v1/attack/techniques/T1530", headers=VIEWER).status_code == 409


async def test_mesh_report_resolves_operator_mapping_against_the_catalog(tmp_path: Path) -> None:
    client = await _app(tmp_path, with_catalog=True)
    client.post("/api/v1/mesh/scan", headers=OPERATOR, json={"asset_id": LAB_ASSET})
    report = client.get("/api/v1/mesh/report", headers=VIEWER).json()
    by_rule = {i["rule_id"]: i["attack"] for i in report["incidents"]}
    pub = by_rule["LAB-PUBLIC"]
    assert pub["catalog_version"] == "99.1" and pub["mapping_source"] == "operator-asserted"
    assert [m["technique_id"] for m in pub["mapped"]] == ["T1530"] and pub["unresolved"] == []
    assert by_rule["LAB-TLS"]["mapped"][0]["name"] == "Network Sniffing"
    # T1078 is not in the synthetic catalog: it must be reported as unresolved, not accepted
    assert by_rule["LAB-MFA"]["mapped"] == [] and by_rule["LAB-MFA"]["unresolved"] == ["T1078"]
    pdf = client.get("/api/v1/mesh/report?format=pdf", headers=VIEWER).content
    assert b"operator-asserted mapping" in pdf and b"NOT verified" in pdf


async def test_mesh_report_marks_mapping_unverified_without_a_catalog(tmp_path: Path) -> None:
    client = await _app(tmp_path, with_catalog=False)
    client.post("/api/v1/mesh/scan", headers=OPERATOR, json={"asset_id": LAB_ASSET})
    report = client.get("/api/v1/mesh/report", headers=VIEWER).json()
    pub = next(i["attack"] for i in report["incidents"] if i["rule_id"] == "LAB-PUBLIC")
    assert pub == {"catalog_version": None, "mapped": [], "unresolved": [], "unverified": ["T1530"]}
