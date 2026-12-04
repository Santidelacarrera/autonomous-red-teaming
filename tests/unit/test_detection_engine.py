"""Correlation windows, evidence attribution and atomic retention limits."""

import asyncio
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from pydantic import ValidationError

from art_sim.detection import (
    DetectionConflictError,
    DetectionLimitError,
    DetectionService,
    DetectionValidationError,
    EventBatch,
    InMemoryDetectionStore,
    TelemetryEvent,
)
from art_sim.detection import store as store_module
from art_sim.domain.models import Asset, AssetType, Environment
from art_sim.inventory import InMemoryInventoryStore, InventoryBundle

NOW = datetime(2026, 12, 3, 12, tzinfo=UTC)


async def setup() -> tuple[DetectionService, InMemoryDetectionStore, Asset]:
    inventory = InMemoryInventoryStore()
    asset = Asset(name="identity-api", asset_type=AssetType.COMPUTE, environment=Environment.SHADOW, provider="example")
    await inventory.merge("acme", InventoryBundle(assets=(asset,)))
    store = InMemoryDetectionStore()
    return DetectionService(store, inventory, clock=lambda: NOW), store, asset


def failure(asset: Asset, *, minutes: int = 0, subject: str = "account-1", **values: object) -> TelemetryEvent:
    return TelemetryEvent.model_validate({"event_id": uuid4(), "asset_id": asset.asset_id,
        "occurred_at": NOW - timedelta(minutes=minutes), "source": "collector-export",
        "category": "authentication", "outcome": "failure", "subject": subject,
        "evidence_refs": ["log:reference"], **values})


async def test_five_distinct_failures_correlate_once_and_replays_do_not_escalate() -> None:
    service, _, asset = await setup()
    events = tuple(failure(asset, minutes=i) for i in range(5))
    result = await service.ingest("acme", EventBatch(events=events), "collector-a")
    assert result.accepted == 5 and result.detections_created == result.incidents_created == 1
    replay = await service.ingest("acme", EventBatch(events=events), "collector-a")
    assert replay.duplicates == 5 and replay.detections_created == 0
    detections, total = await service.list_detections("acme")
    assert total == 1 and set(detections[0].event_ids) == {event.event_id for event in events}
    assert "not proof" in detections[0].evidence_basis


async def test_subject_source_collector_and_time_windows_are_not_mixed() -> None:
    service, _, asset = await setup()
    await service.ingest("acme", EventBatch(events=tuple(failure(asset) for _ in range(4))), "collector-a")
    assert (await service.ingest("acme", EventBatch(events=(failure(asset, subject="other"),)), "collector-a")).detections_created == 0
    assert (await service.ingest("acme", EventBatch(events=(failure(asset),)), "collector-b")).detections_created == 0
    assert (await service.ingest("acme", EventBatch(events=(failure(asset, minutes=6),)), "collector-a")).detections_created == 0
    assert (await service.ingest("acme", EventBatch(events=(failure(asset),)), "collector-a")).detections_created == 1


async def test_parallel_duplicate_batches_commit_one_incident() -> None:
    service, _, asset = await setup()
    batch = EventBatch(events=tuple(failure(asset) for _ in range(5)))
    results = await asyncio.gather(*(service.ingest("acme", batch, "collector-a") for _ in range(10)))
    assert sum(row.accepted for row in results) == 5
    assert sum(row.incidents_created for row in results) == 1


async def test_over_capacity_and_conflicts_preserve_all_existing_state(monkeypatch: pytest.MonkeyPatch) -> None:
    service, store, asset = await setup()
    event = failure(asset)
    await service.ingest("acme", EventBatch(events=(event,)), "collector-a")
    before = await store.snapshot("acme")
    monkeypatch.setattr(store_module, "MAX_EVENTS_PER_ORGANIZATION", 1)
    with pytest.raises(DetectionLimitError):
        await service.ingest("acme", EventBatch(events=(failure(asset),)), "collector-a")
    assert await store.snapshot("acme") == before
    with pytest.raises(DetectionConflictError):
        await service.ingest("acme", EventBatch(events=(event.model_copy(update={"subject": "changed"}),)), "collector-a")
    assert await store.snapshot("acme") == before


@pytest.mark.parametrize("time", [NOW + timedelta(minutes=6), NOW - timedelta(days=8)])
async def test_out_of_window_observations_do_not_change_state(time: datetime) -> None:
    service, store, asset = await setup()
    with pytest.raises(DetectionValidationError):
        await service.ingest("acme", EventBatch(events=(failure(asset, occurred_at=time),)), "collector-a")
    assert not (await store.snapshot("acme")).events


def test_raw_credentials_scope_overrides_naive_dates_and_empty_batches_are_rejected() -> None:
    with pytest.raises(ValidationError):
        EventBatch(events=())
    with pytest.raises(ValidationError):
        TelemetryEvent.model_validate({"event_id": uuid4(), "asset_id": uuid4(), "occurred_at": NOW.replace(tzinfo=None),
            "source": "source", "category": "authentication", "evidence_refs": ["log:1"], "password": "not-accepted"})
