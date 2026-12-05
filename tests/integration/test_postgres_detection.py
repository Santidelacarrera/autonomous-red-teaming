"""Detection transactions against real PostgreSQL using a non-BYPASSRLS application role."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from uuid import UUID, uuid4

import asyncpg
import pytest

from art_sim.adapters import postgres_detection as module
from art_sim.adapters.postgres_detection import PostgresDetectionStore
from art_sim.adapters.postgres_inventory import PostgresInventoryStore
from art_sim.adapters.postgres_store import create_coordinator_pool
from art_sim.detection.models import (
    Detection,
    DetectionSeverity,
    EventBatch,
    EventCategory,
    EventOutcome,
    IncidentStatus,
    IncidentTimelineEntry,
    IncidentUpdate,
    SecurityIncident,
    StoredEvent,
    TelemetryEvent,
)
from art_sim.detection.service import AssetEvidenceReferenceError, DetectionService
from art_sim.detection.store import DetectionConflictError, DetectionLimitError, DetectionStoreError
from art_sim.domain.models import Asset, AssetType, Environment
from art_sim.inventory.models import InventoryBundle
from art_sim.inventory.service import InventoryService
from art_sim.playbooks.service import PlaybookRequest, PlaybookService

pytest_plugins = ["pg_role_plugin"]
_COLLECTOR = sha256(b"verified-issuer:subject").hexdigest()


@pytest.fixture
async def lab(rls_database: tuple[str, str]) -> AsyncGenerator[tuple[PostgresDetectionStore, asyncpg.Pool, UUID, UUID]]:
    pool = await create_coordinator_pool(rls_database[1], min_size=1, max_size=4)
    inventory = PostgresInventoryStore(pool)
    first = Asset(name="payments", asset_type=AssetType.COMPUTE, environment=Environment.PRODUCTION, provider="example")
    foreign = Asset(name="foreign", asset_type=AssetType.COMPUTE, environment=Environment.PRODUCTION, provider="example")
    await inventory.merge("acme", InventoryBundle(assets=(first,)))
    await inventory.merge("foreign", InventoryBundle(assets=(foreign,)))
    try:
        yield PostgresDetectionStore(pool), pool, first.asset_id, foreign.asset_id
    finally:
        await pool.close()


def _event(asset_id: UUID, *, event_id: UUID | None = None, outcome: EventOutcome = EventOutcome.FAILURE) -> StoredEvent:
    now = datetime.now(UTC)
    event = TelemetryEvent(
        event_id=event_id or uuid4(), asset_id=asset_id, occurred_at=now, source="test-collector",
        category=EventCategory.AUTHENTICATION, outcome=outcome, subject="subject-opaque",
        evidence_refs=("collector:reference-001",),
    )
    return StoredEvent(event=event, received_at=now, collector_id=_COLLECTOR, content_sha256=sha256(event.model_dump_json().encode()).hexdigest())


def _derived(event: StoredEvent) -> tuple[Detection, SecurityIncident]:
    now = event.received_at
    key = sha256(str(event.event.asset_id).encode()).hexdigest()
    detection = Detection(
        detection_id=uuid4(), rule_id="auth.failure_burst.v1", correlation_key=key, collector_id=_COLLECTOR,
        asset_id=event.event.asset_id, source=event.event.source, severity=DetectionSeverity.HIGH,
        title="Synthetic deterministic rule evidence", observed_at=now,
        window_start=now-timedelta(minutes=5), window_end=now,
        event_ids=(event.event.event_id,), evidence_basis="Authorized source observation, not confirmed compromise",
    )
    incident = SecurityIncident(
        incident_id=uuid4(), correlation_key=key, detection_ids=(detection.detection_id,), collector_id=_COLLECTOR,
        event_ids=(event.event.event_id,), asset_id=event.event.asset_id, source=event.event.source,
        severity=DetectionSeverity.HIGH, title="Investigate authentication rule match",
        created_at=now, updated_at=now, last_observed_at=now, version=1,
        timeline=(IncidentTimelineEntry(action="opened", actor="rule-engine", at=now, reason="Synthetic test evidence collected."),),
    )
    return detection, incident


async def test_atomic_round_trip_tenant_isolation_and_immutable_replay(lab: tuple[PostgresDetectionStore, asyncpg.Pool, UUID, UUID]) -> None:
    store, _, asset, foreign = lab
    event, other = _event(asset), _event(foreign)
    detection, incident = _derived(event)
    await store.health_check()
    async with store.lock("acme"):
        await store.commit("acme", (event,), (detection,), (incident,))
    async with store.lock("foreign"):
        await store.commit("foreign", (other,), (), ())
    async with store.lock("acme"):
        # The first observed receipt time is retained when a collector retries.
        await store.commit("acme", (event.model_copy(update={"received_at": event.received_at + timedelta(seconds=1)}),), (detection,), ())
    snapshot = await store.snapshot("acme")
    assert snapshot.events == (event,) and snapshot.detections == (detection,) and snapshot.incidents == (incident,)
    assert (await store.snapshot("foreign")).events == (other,)
    assert (await store.snapshot("empty")).events == ()


async def test_conflicting_replay_rolls_back_the_entire_commit_even_if_caught_inside_lock(lab: tuple[PostgresDetectionStore, asyncpg.Pool, UUID, UUID]) -> None:
    store, _, asset, _ = lab
    event = _event(asset)
    async with store.lock("acme"):
        await store.commit("acme", (event,), (), ())
    altered = _event(asset, event_id=event.event.event_id, outcome=EventOutcome.SUCCESS)
    async with store.lock("acme"):
        with pytest.raises(DetectionConflictError):
            await store.commit("acme", (_event(asset), altered), (), ())
    assert (await store.snapshot("acme")).events == (event,)


async def test_foreign_asset_and_evidence_references_cannot_be_inserted(lab: tuple[PostgresDetectionStore, asyncpg.Pool, UUID, UUID]) -> None:
    store, _, asset, foreign = lab
    async with store.lock("acme"):
        with pytest.raises(DetectionStoreError):
            await store.commit("acme", (_event(asset), _event(foreign)), (), ())
    assert (await store.snapshot("acme")).events == ()
    missing = _event(asset)
    detection, _ = _derived(missing)
    async with store.lock("acme"):
        with pytest.raises(DetectionConflictError):
            await store.commit("acme", (), (detection,), ())
    assert (await store.snapshot("acme")).detections == ()


async def test_incident_cas_serializes_replicas_and_preserves_history(lab: tuple[PostgresDetectionStore, asyncpg.Pool, UUID, UUID]) -> None:
    store, pool, asset, _ = lab
    other_replica = PostgresDetectionStore(pool)
    event = _event(asset)
    detection, incident = _derived(event)
    async with store.lock("acme"):
        await store.commit("acme", (event,), (detection,), (incident,))
    updated = incident.model_copy(update={"version": 2, "status": IncidentStatus.INVESTIGATING})

    async def attempt(replica: PostgresDetectionStore) -> bool:
        try:
            async with replica.lock("acme"):
                await replica.commit("acme", (), (), (updated,))
            return True
        except DetectionConflictError:
            return False

    assert sorted(await asyncio.gather(attempt(store), attempt(other_replica))) == [False, True]
    assert (await store.snapshot("acme")).incidents[0].version == 2
    truncated = updated.model_copy(update={"version": 3, "timeline": ()})
    async with store.lock("acme"):
        with pytest.raises(DetectionConflictError):
            await store.commit("acme", (), (), (truncated,))


async def test_cancelled_transaction_keeps_no_partial_evidence(lab: tuple[PostgresDetectionStore, asyncpg.Pool, UUID, UUID]) -> None:
    store, _, asset, _ = lab
    committed = asyncio.Event()
    wait = asyncio.Event()

    async def operation() -> None:
        async with store.lock("acme"):
            event = _event(asset)
            detection, incident = _derived(event)
            await store.commit("acme", (event,), (detection,), (incident,))
            committed.set()
            await wait.wait()

    task = asyncio.create_task(operation())
    await asyncio.wait_for(committed.wait(), timeout=5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    snapshot = await store.snapshot("acme")
    assert not snapshot.events and not snapshot.detections and not snapshot.incidents


async def test_write_requires_owned_lock_and_inherited_context_cannot_share_connection(lab: tuple[PostgresDetectionStore, asyncpg.Pool, UUID, UUID]) -> None:
    store, _, asset, _ = lab
    with pytest.raises(DetectionStoreError, match="require"):
        await store.commit("acme", (_event(asset),), (), ())
    async with store.lock("acme"):
        with pytest.raises(DetectionStoreError, match="tasks"):
            await asyncio.create_task(store.snapshot("acme"))
        with pytest.raises(DetectionStoreError, match="organizations"):
            await store.snapshot("foreign")


async def test_store_capacity_is_enforced_atomically(lab: tuple[PostgresDetectionStore, asyncpg.Pool, UUID, UUID], monkeypatch: pytest.MonkeyPatch) -> None:
    store, _, asset, _ = lab
    monkeypatch.setattr(module, "MAX_EVENTS_PER_ORGANIZATION", 1)
    async with store.lock("acme"):
        with pytest.raises(DetectionLimitError):
            await store.commit("acme", (_event(asset), _event(asset)), (), ())
    assert (await store.snapshot("acme")).events == ()


async def test_database_rls_hides_foreign_rows_and_makes_evidence_append_only(
    lab: tuple[PostgresDetectionStore, asyncpg.Pool, UUID, UUID], rls_database: tuple[str, str],
) -> None:
    store, _, asset, foreign = lab
    for tenant, asset_id in (("acme", asset), ("foreign", foreign)):
        event = _event(asset_id)
        detection, incident = _derived(event)
        async with store.lock(tenant):
            await store.commit(tenant, (event,), (detection,), (incident,))
    conn = await asyncpg.connect(rls_database[1])
    try:
        assert await conn.fetchval("SELECT count(*) FROM security_events") == 0
        async with conn.transaction():
            await conn.execute("SELECT set_config('app.scope','tenant',true),set_config('app.organization_id','acme',true)")
            # Deliberately no WHERE: the database mediates this accidental omission.
            assert await conn.fetchval("SELECT count(*) FROM security_events") == 1
            for statement in ("DELETE FROM security_events", "UPDATE security_detections SET observed_at=now()"):
                    with pytest.raises(asyncpg.InsufficientPrivilegeError):
                        async with conn.transaction():
                            await conn.execute(statement)
            assert await conn.fetchval("SELECT count(*) FROM security_detections") == 1
    finally:
        await conn.close()


async def test_health_rejects_superuser_and_missing_rls(
    lab: tuple[PostgresDetectionStore, asyncpg.Pool, UUID, UUID], rls_database: tuple[str, str],
) -> None:
    store, _, _, _ = lab
    unsafe_pool = await create_coordinator_pool(rls_database[0], min_size=1, max_size=1)
    try:
        with pytest.raises(DetectionStoreError, match="unprivileged"):
            await PostgresDetectionStore(unsafe_pool).health_check()
        async with unsafe_pool.acquire() as conn:
            await conn.execute("ALTER TABLE security_events NO FORCE ROW LEVEL SECURITY")
        with pytest.raises(DetectionStoreError, match="row-level"):
            await store.health_check()
    finally:
        await unsafe_pool.close()


@pytest.mark.parametrize("grant", ["DELETE ON security_events", "INSERT ON security_replay_tombstones"])
async def test_health_rejects_ordinary_api_role_with_maintenance_privileges(
    lab: tuple[PostgresDetectionStore, asyncpg.Pool, UUID, UUID], rls_database: tuple[str, str], grant: str,
) -> None:
    store, pool, _, _ = lab
    async with pool.acquire() as conn:
        role = await conn.fetchval("SELECT current_user")
    owner = await asyncpg.connect(rls_database[0])
    try:
        await owner.execute(f'GRANT {grant} TO "{role}"')
        with pytest.raises(DetectionStoreError, match="forbidden"):
            await store.health_check()
    finally:
        await owner.close()


async def test_security_evidence_byte_limit_rolls_back_even_when_refusal_is_caught(
    lab: tuple[PostgresDetectionStore, asyncpg.Pool, UUID, UUID], monkeypatch: pytest.MonkeyPatch,
) -> None:
    store, _, asset, _ = lab
    monkeypatch.setattr(module, "MAX_RETAINED_BYTES", 0)
    async with store.lock("acme"):
        with pytest.raises(DetectionLimitError, match="byte"):
            await store.commit("acme", (_event(asset),), (), ())
    assert (await store.snapshot("acme")).events == ()


async def test_service_investigation_and_resolution_work_with_one_pool_connection(rls_database: tuple[str, str]) -> None:
    """Exercise the actual shared inventory/detection composition, not just storage rows."""
    pool = await create_coordinator_pool(rls_database[1], min_size=1, max_size=1)
    store = PostgresDetectionStore(pool)
    inventory = PostgresInventoryStore(pool, borrowed_connection=store.connection_for_inventory)
    asset = Asset(name="single-connection-lab", asset_type=AssetType.COMPUTE, environment=Environment.SHADOW, provider="example")
    now = datetime.now(UTC)
    service = DetectionService(store, inventory, clock=lambda: now)
    try:
        async with asyncio.timeout(15):
            await inventory.merge("acme", InventoryBundle(assets=(asset,)))
            event = TelemetryEvent.model_validate({
                "event_id": uuid4(), "asset_id": asset.asset_id, "occurred_at": now-timedelta(minutes=1),
                "source": "single-connection-export", "category": "configuration", "control": "public_access",
                "configuration_state": "insecure", "evidence_refs": ["lab:one-pool-connection"],
            })
            receipt = await service.ingest("acme", EventBatch(events=(event,)), _COLLECTOR)
            incident = receipt.incident_ids[0]
            investigated = await PlaybookService(service, InventoryService(inventory)).run(
                "acme", incident, PlaybookRequest(expected_version=1, playbook_id="incident-triage"), "analyst",
            )
            assert investigated.version == 2 and investigated.playbook_runs
            values = event.model_dump()
            values.update(event_id=uuid4(), occurred_at=now-timedelta(seconds=1), category="verification", outcome="success", configuration_state=None)
            verified = TelemetryEvent.model_validate(values)
            await service.ingest("acme", EventBatch(events=(verified,)), _COLLECTOR)
            resolved = await service.update_incident("acme", incident, IncidentUpdate(
                expected_version=2, status=IncidentStatus.RESOLVED, reason="Reviewed the later collector observation.",
                verification_event_id=verified.event_id,
            ), "analyst")
            assert resolved.status is IncidentStatus.RESOLVED
            # Reconstruct the services to prove the result is not held by the service instance.
            restored = DetectionService(PostgresDetectionStore(pool), PostgresInventoryStore(pool))
            assert (await restored.get_incident("acme", incident)).verification_event_id == verified.event_id
            with pytest.raises(AssetEvidenceReferenceError):
                async with service.guard_asset_delete("acme", asset.asset_id):
                    await inventory.delete_asset("acme", asset.asset_id)
            unreferenced = Asset(name="removable", asset_type=AssetType.COMPUTE, environment=Environment.SHADOW, provider="example")
            await inventory.merge("acme", InventoryBundle(assets=(unreferenced,)))
            async with service.guard_asset_delete("acme", unreferenced.asset_id):
                assert await inventory.delete_asset("acme", unreferenced.asset_id)
    finally:
        await pool.close()


async def test_borrowed_inventory_connection_refuses_another_tenant_or_task(rls_database: tuple[str, str]) -> None:
    pool = await create_coordinator_pool(rls_database[1], min_size=1, max_size=1)
    store = PostgresDetectionStore(pool)
    inventory = PostgresInventoryStore(pool, borrowed_connection=store.connection_for_inventory)
    try:
        async with asyncio.timeout(5), store.lock("acme"):
            with pytest.raises(DetectionStoreError):
                await inventory.asset_count("foreign")
            task = asyncio.create_task(inventory.asset_count("acme"))
            with pytest.raises(DetectionStoreError):
                await task
            assert await inventory.asset_count("acme") == 0
    finally:
        await pool.close()


async def test_sql_pages_totals_and_case_evidence_are_scoped_without_full_snapshot(
    lab: tuple[PostgresDetectionStore, asyncpg.Pool, UUID, UUID], monkeypatch: pytest.MonkeyPatch,
) -> None:
    store, _, asset, foreign = lab
    cases = []
    for _ in range(3):
        event = _event(asset)
        detection, incident = _derived(event)
        async with store.lock("acme"):
            await store.commit("acme", (event,), (detection,), (incident,))
        cases.append(incident)
    async with store.lock("foreign"):
        await store.commit("foreign", (_event(foreign),), (), ())

    async def forbidden(*args: object) -> None:
        raise AssertionError("Pages must not load the entire tenant")

    monkeypatch.setattr(store, "snapshot", forbidden)
    rows, total = await store.events_page("acme", 1, 1)
    assert len(rows) == 1 and total == 3
    assert await store.events_page("acme", 1, 99) == ([], 3)
    assert (await store.detections_page("acme", 2, 0))[1] == 3
    assert len((await store.incidents_page("acme", 2, 0, IncidentStatus.OPEN))[0]) == 2
    assert await store.incidents_page("acme", 2, 0, IncidentStatus.CLOSED) == ([], 0)
    assert await store.counts("acme") == (3, 3, {IncidentStatus.OPEN: 3})
    assert await store.counts("foreign") == (1, 0, {})
    assert await store.get_incident("foreign", cases[0].incident_id) is None
    assert await store.get_incident("acme", cases[0].incident_id) == cases[0]
    snapshot = await store.incident_snapshot("acme", cases[0].incident_id)
    assert len(snapshot.events) == len(snapshot.detections) == len(snapshot.incidents) == 1


async def test_late_contradiction_closure_and_verification_renewal_survive_replicas(
    lab: tuple[PostgresDetectionStore, asyncpg.Pool, UUID, UUID],
) -> None:
    from art_sim.detection.models import IncidentUpdate
    from art_sim.detection.service import (
        DetectionService,
        IncidentNotFoundError,
        IncidentStateError,
    )

    store, pool, asset, _ = lab
    now = datetime.now(UTC)

    def replica(adapter: PostgresDetectionStore) -> DetectionService:
        inventory = PostgresInventoryStore(pool, borrowed_connection=adapter.connection_for_inventory)
        return DetectionService(adapter, inventory, clock=lambda: now)

    first, second = replica(store), replica(PostgresDetectionStore(pool))

    def observation(at: datetime, *, verification: bool = False) -> TelemetryEvent:
        return TelemetryEvent.model_validate({
            "event_id": uuid4(), "asset_id": asset, "occurred_at": at,
            "source": "renewal-fixture", "category": "verification" if verification else "configuration",
            "control": "public_access", "configuration_state": None if verification else "insecure",
            "outcome": "success" if verification else "unknown", "evidence_refs": ["fixture:reverification"],
        })

    initial = observation(now - timedelta(minutes=4))
    receipt = await first.ingest("acme", EventBatch(events=(initial,)), _COLLECTOR)
    identifier = receipt.incident_ids[0]
    original_proof = observation(now - timedelta(minutes=3), verification=True)
    await first.ingest("acme", EventBatch(events=(original_proof,)), _COLLECTOR)
    resolved = await first.update_incident("acme", identifier, IncidentUpdate(
        expected_version=1, status=IncidentStatus.RESOLVED,
        verification_event_id=original_proof.event_id, reason="Reviewed the first attributable verification.",
    ), "reviewer")
    regression = observation(original_proof.occurred_at)
    matched = await second.ingest("acme", EventBatch(events=(regression,)), _COLLECTOR)
    assert matched.detections_created == matched.incidents_created == 1
    with pytest.raises(IncidentStateError):
        await second.update_incident("acme", identifier, IncidentUpdate(
            expected_version=resolved.version, status=IncidentStatus.CLOSED,
            reason="Contradicted evidence must prevent this closure.",
        ), "reviewer")
    assert await first.get_incident("acme", identifier) == resolved
    with pytest.raises(IncidentNotFoundError):
        await second.get_incident("foreign", identifier)
    replacement = observation(now - timedelta(minutes=1), verification=True)
    await second.ingest("acme", EventBatch(events=(replacement,)), _COLLECTOR)
    change = IncidentUpdate(expected_version=resolved.version, status=IncidentStatus.RESOLVED,
        verification_event_id=replacement.event_id, reason="Renewed against strictly later source verification.")

    async def renew(service: DetectionService) -> bool:
        try:
            await service.update_incident("acme", identifier, change, "reviewer")
            return True
        except DetectionConflictError:
            return False

    assert sorted(await asyncio.gather(renew(first), renew(second))) == [False, True]
    refreshed = await second.get_incident("acme", identifier)
    assert refreshed.version == resolved.version + 1 and refreshed.verification_event_id == replacement.event_id
    assert original_proof.event_id in refreshed.event_ids
    closed = await first.update_incident("acme", identifier, IncidentUpdate(
        expected_version=refreshed.version, status=IncidentStatus.CLOSED,
        reason="Close after renewing and reviewing the source proof.",
    ), "reviewer")
    assert (await second.get_incident("acme", identifier)).status is IncidentStatus.CLOSED
    archive = await second.export_incident("acme", identifier)
    assert sha256(archive["content"].encode()).hexdigest() == archive["sha256"]
    case_snapshot = await store.incident_snapshot("acme", identifier)
    assert {row.event.event_id for row in case_snapshot.events} == {initial.event_id, original_proof.event_id, replacement.event_id}
    assert case_snapshot.incidents == (closed,)
