"""Routine reads never deserialize a whole tenant; incomplete archives fail closed."""
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest

from art_sim.detection import (
    DetectionService,
    DetectionSnapshot,
    DetectionStoreError,
    EventBatch,
    IncidentNotFoundError,
    IncidentStatus,
    InMemoryDetectionStore,
    TelemetryEvent,
)
from art_sim.domain.models import Asset, AssetType, Environment
from art_sim.inventory import InMemoryInventoryStore, InventoryBundle


async def setup() -> tuple[DetectionService, InMemoryDetectionStore, UUID]:
    inventory, store = InMemoryInventoryStore(), InMemoryDetectionStore()
    assets = tuple(Asset(name=f"read-lab-{index}", asset_type=AssetType.COMPUTE, environment=Environment.SHADOW, provider="example") for index in range(3))
    await inventory.merge("acme", InventoryBundle(assets=assets))
    service = DetectionService(store, inventory)
    events = tuple(TelemetryEvent.model_validate({"event_id": uuid4(), "asset_id": asset.asset_id,
        "occurred_at": datetime.now(UTC)-timedelta(minutes=1), "source": "read-export", "category": "configuration",
        "control": "public_access", "configuration_state": "insecure", "evidence_refs": ["lab:page"]}) for asset in assets)
    receipt = await service.ingest("acme", EventBatch(events=events), "collector")
    return service, store, receipt.incident_ids[0]


async def test_paging_counts_detail_and_evidence_do_not_load_tenant_snapshot(monkeypatch: pytest.MonkeyPatch) -> None:
    service, store, incident = await setup()

    async def forbidden(*args: object) -> DetectionSnapshot:
        raise AssertionError("The entire tenant must not be read")

    monkeypatch.setattr(store, "snapshot", forbidden)
    events, total = await service.list_events("acme", limit=1, offset=1)
    assert len(events) == 1 and total == 3
    assert (await service.list_events("acme", offset=50)) == ([], 3)
    assert len((await service.list_detections("acme", limit=2))[0]) == 2
    assert (await service.list_incidents("acme", status=IncidentStatus.CLOSED)) == ([], 0)
    assert (await service.list_incidents("acme", limit=1))[1] == 3
    assert (await service.get_incident("acme", incident)).incident_id == incident
    assert (await service.summary("acme"))["active_incidents"] == 3
    assert (await service.summary("foreign"))["events"] == 0
    with pytest.raises(IncidentNotFoundError):
        await service.get_incident("foreign", incident)
    evidence, detections = await service.evidence("acme", incident)
    assert len(evidence) == len(detections) == 1
    assert (await service.export_incident("acme", incident))["sha256"]


async def test_export_refuses_missing_referenced_evidence(monkeypatch: pytest.MonkeyPatch) -> None:
    service, store, incident = await setup()
    case = await service.get_incident("acme", incident)

    async def incomplete(*args: object) -> DetectionSnapshot:
        return DetectionSnapshot(incidents=(case,))

    monkeypatch.setattr(store, "incident_snapshot", incomplete)
    with pytest.raises(DetectionStoreError, match="missing referenced"):
        await service.export_incident("acme", incident)
