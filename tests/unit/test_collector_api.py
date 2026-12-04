"""Own-ASGI integration: a committed observation with a lost acknowledgement is replayed safely."""

from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from uuid import uuid4

import httpx

from art_sim.api.app import create_app
from art_sim.api.security import DevelopmentHeaderAuthenticator
from art_sim.api.services import ApprovalService, ScenarioCatalog, SimulationService
from art_sim.collector import CollectorClient, prepare_input
from art_sim.collector.checkpoint import deliver
from art_sim.detection import DetectionService, EventBatch, InMemoryDetectionStore, TelemetryEvent
from art_sim.domain.models import Asset, AssetType, Environment
from art_sim.inventory import InMemoryInventoryStore, InventoryBundle, InventoryService
from art_sim.platform.health import HealthService
from art_sim.platform.sqlite import SqliteOperationalStore


async def test_committed_event_lost_ack_is_replayed_once_and_resume_skips_confirmed_batches(tmp_path: Path) -> None:
    inventory = InMemoryInventoryStore()
    asset = Asset(name="approved-test-asset", asset_type=AssetType.COMPUTE,
                  environment=Environment.SHADOW, provider="example")
    await inventory.merge("acme", InventoryBundle(assets=(asset,)))
    operations = SqliteOperationalStore(tmp_path / "operations.sqlite3")
    await operations.initialize()
    detection = DetectionService(InMemoryDetectionStore(), inventory)
    app = create_app(SimulationService(operations, ScenarioCatalog(("shadow-demo",))), ApprovalService(operations),
                     HealthService({}), DevelopmentHeaderAuthenticator(enabled=True),
                     inventory_service=InventoryService(inventory), detection_service=detection)
    event = TelemetryEvent.model_validate({"event_id": uuid4(), "asset_id": asset.asset_id,
                           "occurred_at": datetime.now(UTC) - timedelta(minutes=1), "source": "approved-export",
                           "category": "configuration", "control": "public_access", "configuration_state": "insecure",
                           "evidence_refs": ("export:own-reference",)})
    source, checkpoint = tmp_path / "events.json", tmp_path / "progress.json"
    source.write_text(EventBatch(events=(event,)).model_dump_json(), encoding="utf-8")
    prepared = prepare_input(source)

    class LostAcknowledgement(httpx.AsyncBaseTransport):
        def __init__(self) -> None:
            self.wire = httpx.ASGITransport(app=app)
            self.posts = 0

        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            response = await self.wire.handle_async_request(request)
            if request.method == "POST":
                self.posts += 1
                if self.posts == 1:
                    assert response.status_code == 202
                    await response.aclose()
                    raise httpx.ReadError("Simulated lost acknowledgement after own API committed")
            return response

        async def aclose(self) -> None:
            await self.wire.aclose()

    async def no_sleep(seconds: float) -> None:
        pass

    transport = LostAcknowledgement()
    async with CollectorClient("http://127.0.0.1", "development:collector:machine-1#acme",
                               transport=transport, sleep=no_sleep) as collector:
        state = await deliver(prepared, collector, checkpoint, interval_seconds=0)
        resumed = await deliver(prepared, collector, checkpoint, interval_seconds=0)
    assert state == resumed and state.next_batch == 1
    assert state.accepted == 0 and state.duplicates == 1 and transport.posts == 2
    assert state.identity.organization_id == "acme"
    assert state.identity.collector_id == sha256(b"art-sim-development\0machine-1").hexdigest()
    summary = await detection.summary("acme")
    assert summary["events"] == 1 and summary["detections"] == 1 and summary["incidents"] == 1
    incidents, count = await detection.list_incidents("acme")
    assert count == 1 and incidents[0].status == "open" and not incidents[0].playbook_runs
