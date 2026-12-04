"""Security operation auditing refuses before writes and reports truthful post-commit outcomes."""
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid4

import httpx
import pytest

from art_sim.api.app import create_app
from art_sim.api.security import DevelopmentHeaderAuthenticator
from art_sim.api.services import ApprovalService, ScenarioCatalog, SimulationService
from art_sim.detection import DetectionService, InMemoryDetectionStore
from art_sim.domain.exceptions import DependencyUnavailableError
from art_sim.domain.models import Asset, AssetType, Environment
from art_sim.inventory import InMemoryInventoryStore, InventoryBundle, InventoryService
from art_sim.observability.telemetry import MetricsRegistry
from art_sim.platform.health import HealthService
from art_sim.platform.sqlite import SqliteOperationalStore
from art_sim.security.audit import InMemorySecurityAuditSink, SecurityAuditEvent, SecurityEventType

ADMIN = {"Authorization": "Bearer development:admin:analyst#acme"}
EVENTS = {
    "ingest": SecurityEventType.TELEMETRY_INGESTED,
    "update": SecurityEventType.INCIDENT_CHANGED,
    "playbook": SecurityEventType.PLAYBOOK_COMPLETED,
}


class Audit(InMemorySecurityAuditSink):
    down = False
    failing: SecurityEventType | None = None
    unexpected = False

    async def health_check(self) -> None:
        if self.down:
            raise DependencyUnavailableError("Audit storage is unavailable")

    async def append(self, event: SecurityAuditEvent) -> None:
        if event.event_type is self.failing:
            if self.unexpected:
                raise RuntimeError("Unexpected completion audit error")
            raise DependencyUnavailableError("Audit append failed")
        await super().append(event)


@pytest.mark.parametrize("action", EVENTS)
@pytest.mark.parametrize("outage", ["before", "after", "unexpected-after"])
async def test_audit_failure_never_creates_an_ambiguous_mutation(tmp_path: Path, action: str, outage: str) -> None:
    inventory = InMemoryInventoryStore()
    asset = Asset(name="audit-lab", asset_type=AssetType.COMPUTE, environment=Environment.SHADOW, provider="example")
    await inventory.merge("acme", InventoryBundle(assets=(asset,)))
    storage = SqliteOperationalStore(tmp_path / "operations.db")
    await storage.initialize()
    detection = DetectionService(InMemoryDetectionStore(), inventory)
    audit, metrics = Audit(), MetricsRegistry()
    app = create_app(SimulationService(storage, ScenarioCatalog(("shadow-demo",))), ApprovalService(storage),
                     HealthService({}), DevelopmentHeaderAuthenticator(enabled=True),
                     inventory_service=InventoryService(inventory), detection_service=detection,
                     security_audit=audit, security_metrics=metrics)
    event = {"event_id": str(uuid4()), "asset_id": str(asset.asset_id), "occurred_at": (datetime.now(UTC)-timedelta(minutes=1)).isoformat(),
             "source": "approved-export", "category": "configuration", "control": "public_access", "configuration_state": "insecure", "evidence_refs": ["lab:audit"]}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://test", headers=ADMIN) as client:
        created = await client.post("/api/v1/telemetry/events", json={"events": [event]})
        incident = created.json()["incident_ids"][0]
        body: dict[str, object]
        if action == "ingest":
            path, body = "/api/v1/telemetry/events", {"events": [{**event, "event_id": str(uuid4())}]}
        elif action == "update":
            path, body = f"/api/v1/incidents/{incident}/update", {"expected_version": 1, "status": "investigating", "reason": "Investigate the source observations."}
        else:
            path, body = f"/api/v1/incidents/{incident}/playbooks", {"expected_version": 1, "playbook_id": "incident-triage"}
        audit.down = outage == "before"
        completed = outage != "before"
        audit.failing = EVENTS[action] if completed else None
        audit.unexpected = outage == "unexpected-after"
        response = await client.post(path, json=body)
        assert response.status_code == (503 if outage == "before" else 202 if action == "ingest" else 200)
        state = await detection.summary("acme")
        case = await detection.get_incident("acme", UUID(incident))
        assert state["events"] == (2 if action == "ingest" and completed else 1)
        assert case.version == (2 if action != "ingest" and completed else 1)
        assert metrics.snapshot().get("audit_append_failed_total", 0) == int(completed)
