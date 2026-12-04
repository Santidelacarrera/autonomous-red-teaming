"""Governed retention against a real migrated PostgreSQL and a dedicated non-owner role."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from typing import Any
from urllib.parse import urlsplit, urlunsplit
from uuid import UUID, uuid4

import asyncpg
import pytest

from art_sim.adapters import postgres_detection_maintenance as module
from art_sim.adapters.postgres_detection import PostgresDetectionStore
from art_sim.adapters.postgres_detection_maintenance import PostgresDetectionMaintenanceStore
from art_sim.adapters.postgres_inventory import PostgresInventoryStore
from art_sim.adapters.postgres_store import create_coordinator_pool
from art_sim.detection.archival import (
    ArchiveEnvelope,
    SecurityArchive,
    build_archive,
    decode_archive,
    snapshot_digest,
)
from art_sim.detection.models import (
    Detection,
    DetectionSeverity,
    DetectionSnapshot,
    EventCategory,
    EventOutcome,
    IncidentStatus,
    IncidentTimelineEntry,
    SecurityIncident,
    StoredEvent,
    TelemetryEvent,
)
from art_sim.detection.store import DetectionConflictError, DetectionLimitError, DetectionStoreError
from art_sim.domain.models import Asset, AssetType, Environment
from art_sim.inventory.models import InventoryBundle

pytest_plugins = ["pg_role_plugin"]
COLLECTOR = sha256(b"own-maintenance-test-collector").hexdigest()


@dataclass
class MaintenanceLab:
    operator: PostgresDetectionMaintenanceStore
    application: PostgresDetectionStore
    inventory: PostgresInventoryStore
    pool: Any
    admin_dsn: str
    role: str
    asset_id: UUID
    foreign_id: UUID
    now: datetime


@pytest.fixture
async def lab(rls_database: tuple[str, str]) -> AsyncGenerator[MaintenanceLab]:
    admin_dsn, app_dsn = rls_database
    role, password = "art_t_maintenance_" + uuid4().hex[:12], uuid4().hex
    admin = await asyncpg.connect(admin_dsn)
    try:
        await admin.execute(f'CREATE ROLE "{role}" LOGIN PASSWORD \'{password}\' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT')
        for table in ("security_events", "security_detections", "security_incidents"):
            await admin.execute(f'GRANT SELECT,INSERT,DELETE ON public.{table} TO "{role}"')
        for table in ("security_replay_tombstones", "security_retention_receipts"):
            await admin.execute(f'GRANT SELECT,INSERT ON public.{table} TO "{role}"')
        await admin.execute(f'GRANT SELECT ON public.inventory_assets TO "{role}"')
    finally:
        await admin.close()
    parts = urlsplit(admin_dsn)
    maintenance_dsn = urlunsplit((parts.scheme, f"{role}:{password}@{parts.netloc.rsplit('@', 1)[-1]}", parts.path, parts.query, parts.fragment))
    pool = await create_coordinator_pool(maintenance_dsn, min_size=1, max_size=3)
    app_pool = await create_coordinator_pool(app_dsn, min_size=1, max_size=3)
    inventory = PostgresInventoryStore(app_pool)
    first = Asset(name="archived-asset", asset_type=AssetType.COMPUTE, environment=Environment.SHADOW, provider="example")
    foreign = Asset(name="foreign-asset", asset_type=AssetType.COMPUTE, environment=Environment.SHADOW, provider="example")
    try:
        await inventory.merge("acme", InventoryBundle(assets=(first,)))
        await inventory.merge("foreign", InventoryBundle(assets=(foreign,)))
        yield MaintenanceLab(PostgresDetectionMaintenanceStore(pool), PostgresDetectionStore(app_pool), inventory,
                             pool, admin_dsn, role, first.asset_id, foreign.asset_id, datetime.now(UTC))
    finally:
        await pool.close()
        await app_pool.close()
        admin = await asyncpg.connect(admin_dsn)
        try:
            # The throwaway fixture owns both database and this generated test role.
            await admin.execute(f'DROP OWNED BY "{role}"')
            await admin.execute(f'DROP ROLE "{role}"')
        finally:
            await admin.close()


def event(asset: UUID, at: datetime, *, verification: bool = False) -> StoredEvent:
    row = TelemetryEvent(event_id=uuid4(), asset_id=asset, occurred_at=at, source="approved-test-export",
                         category=EventCategory.VERIFICATION if verification else EventCategory.AUTHENTICATION,
                         outcome=EventOutcome.SUCCESS if verification else EventOutcome.FAILURE,
                         evidence_refs=("export:own-private-reference",))
    return StoredEvent(event=row, received_at=at, collector_id=COLLECTOR,
                       content_sha256=sha256(row.model_dump_json().encode()).hexdigest())


async def archived_case(lab: MaintenanceLab) -> tuple[ArchiveEnvelope, SecurityArchive, DetectionSnapshot]:
    at = lab.now - timedelta(days=20)
    observation, verification = event(lab.asset_id, at), event(lab.asset_id, at + timedelta(minutes=1), verification=True)
    correlation = sha256(str(lab.asset_id).encode()).hexdigest()
    detection = Detection(detection_id=uuid4(), rule_id="auth.failure_burst.v1", correlation_key=correlation,
                          collector_id=COLLECTOR, asset_id=lab.asset_id, source=observation.event.source,
                          severity=DetectionSeverity.HIGH, title="Authorized historical evidence",
                          observed_at=at, window_start=at, window_end=at, event_ids=(observation.event.event_id,),
                          evidence_basis="Own synthetic source observation, not confirmed compromise")
    incident = SecurityIncident(incident_id=uuid4(), correlation_key=correlation, collector_id=COLLECTOR,
                                asset_id=lab.asset_id, source=observation.event.source, severity=DetectionSeverity.HIGH,
                                title="Historical resolved investigation", detection_ids=(detection.detection_id,),
                                event_ids=(observation.event.event_id,), created_at=at, updated_at=at,
                                last_observed_at=at, version=1, timeline=(IncidentTimelineEntry(action="opened", actor="test-rule",
                                at=at, reason="Authorized historical test observation."),))
    async with lab.application.lock("acme"):
        await lab.application.commit("acme", (observation, verification), (detection,), (incident,))
        await lab.application.commit("acme", (), (), (incident.model_copy(update={"version": 2, "status": IncidentStatus.INVESTIGATING}),))
        await lab.application.commit("acme", (), (), (incident.model_copy(update={"version": 3, "status": IncidentStatus.CLOSED,
                                     "verification_event_id": verification.event.event_id, "updated_at": at + timedelta(minutes=2)}),))
    snapshot = await lab.operator.snapshot("acme")
    envelope = build_archive(snapshot, "acme", lab.now - timedelta(days=8), lab.now)
    verified, archive = decode_archive(envelope.model_dump_json().encode(), "acme")
    assert verified == envelope and archive.selection.counts == {"events": 2, "detections": 1, "incidents": 1}
    return envelope, archive, snapshot


async def ledger_counts(lab: MaintenanceLab) -> tuple[int, int]:
    async with lab.operator.lock("acme"):
        conn = lab.operator.connection_for_inventory("acme")
        assert conn is not None
        row = await conn.fetchrow("SELECT (SELECT count(*) FROM security_replay_tombstones WHERE organization_id='acme') AS tombs,"
                                  "(SELECT count(*) FROM security_retention_receipts WHERE organization_id='acme') AS receipts")
        return int(row["tombs"]), int(row["receipts"])


async def test_round_trip_preserves_closed_case_version_tenant_and_immutable_ledgers(lab: MaintenanceLab) -> None:
    envelope, archive, original = await archived_case(lab)
    foreign = event(lab.foreign_id, lab.now)
    async with lab.application.lock("foreign"):
        await lab.application.commit("foreign", (foreign,), (), ())
    await lab.operator.health_check()
    async with lab.operator.lock("acme"):
        receipt = await lab.operator.prune("acme", envelope, archive, lab.now)
        repeated = await lab.operator.prune("acme", envelope, archive, lab.now)
        assert receipt == repeated
    assert receipt.actor == lab.role and receipt.before_sha256 == archive.snapshot_sha256
    assert receipt.after_sha256 == snapshot_digest(DetectionSnapshot())
    assert (receipt.events, receipt.detections, receipt.incidents) == (2, 1, 1)
    assert await ledger_counts(lab) == (2, 1)
    assert await lab.operator.snapshot("acme") == DetectionSnapshot()
    assert (await lab.operator.snapshot("foreign")).events == (foreign,)
    async with lab.operator.lock("acme"):
        restored = await lab.operator.restore("acme", envelope, archive, lab.now)
    assert restored.before_sha256 == receipt.after_sha256 and restored.after_sha256 == receipt.before_sha256
    assert snapshot_digest(await lab.operator.snapshot("acme")) == snapshot_digest(original)
    assert (await lab.operator.snapshot("acme")).incidents[0].version == 3
    assert await ledger_counts(lab) == (2, 2)
    async with lab.operator.lock("acme"):
        repeated_restore = await lab.operator.restore("acme", envelope, archive, lab.now)
    assert repeated_restore == restored
    assert await ledger_counts(lab) == (2, 2)


async def test_over_budget_legacy_evidence_can_be_pruned_to_recover_capacity(lab: MaintenanceLab, monkeypatch: pytest.MonkeyPatch) -> None:
    envelope, archive, _ = await archived_case(lab)
    monkeypatch.setattr(module, "MAX_RETAINED_BYTES", 1)
    async with lab.operator.lock("acme"):
        receipt = await lab.operator.prune("acme", envelope, archive, lab.now)
    assert receipt.events == 2 and await lab.operator.snapshot("acme") == DetectionSnapshot()
    assert await ledger_counts(lab) == (2, 1)


async def test_already_confirmed_restore_does_not_consume_receipt_capacity(lab: MaintenanceLab, monkeypatch: pytest.MonkeyPatch) -> None:
    envelope, archive, _ = await archived_case(lab)
    async with lab.operator.lock("acme"):
        await lab.operator.prune("acme", envelope, archive, lab.now)
        restored = await lab.operator.restore("acme", envelope, archive, lab.now)
    monkeypatch.setattr(module, "MAX_RETENTION_RECEIPTS", 2)
    async with lab.operator.lock("acme"):
        assert await lab.operator.restore("acme", envelope, archive, lab.now) == restored
    assert await ledger_counts(lab) == (2, 2)


async def test_stale_archive_and_wrong_tenant_never_modify_evidence(lab: MaintenanceLab) -> None:
    envelope, archive, _ = await archived_case(lab)
    async with lab.application.lock("acme"):
        await lab.application.commit("acme", (event(lab.asset_id, lab.now),), (), ())
    current = await lab.operator.snapshot("acme")
    async with lab.operator.lock("acme"):
        with pytest.raises(DetectionConflictError, match="changed"):
            await lab.operator.prune("acme", envelope, archive, lab.now)
        with pytest.raises(DetectionConflictError, match="verified archive"):
            await lab.operator.prune("foreign", envelope, archive, lab.now)
    assert await lab.operator.snapshot("acme") == current
    assert await ledger_counts(lab) == (0, 0)


async def test_maintenance_requires_owning_lock_task_and_existing_local_prune(lab: MaintenanceLab) -> None:
    envelope, archive, original = await archived_case(lab)
    with pytest.raises(DetectionStoreError, match="owned tenant"):
        await lab.operator.prune("acme", envelope, archive, lab.now)
    async with lab.operator.lock("acme"):
        child = asyncio.create_task(lab.operator.prune("acme", envelope, archive, lab.now))
        with pytest.raises(DetectionStoreError, match="tasks"):
            await child
        with pytest.raises(DetectionConflictError, match="prune receipt"):
            await lab.operator.restore("acme", envelope, archive, lab.now)
    assert await lab.operator.snapshot("acme") == original and await ledger_counts(lab) == (0, 0)


@pytest.mark.parametrize("permission", ["UPDATE ON security_incidents", "UPDATE(body) ON security_events",
                                      "DELETE ON security_replay_tombstones", "DELETE ON security_retention_receipts",
                                      "TRUNCATE ON security_events"])
async def test_health_and_mutation_reject_excessive_maintenance_permissions(lab: MaintenanceLab, permission: str) -> None:
    envelope, archive, original = await archived_case(lab)
    admin = await asyncpg.connect(lab.admin_dsn)
    try:
        await admin.execute(f'GRANT {permission} TO "{lab.role}"')
    finally:
        await admin.close()
    with pytest.raises(DetectionStoreError, match="alter protected"):
        await lab.operator.health_check()
    async with lab.operator.lock("acme"):
        with pytest.raises(DetectionStoreError, match="alter protected"):
            await lab.operator.prune("acme", envelope, archive, lab.now)
    assert await lab.operator.snapshot("acme") == original and await ledger_counts(lab) == (0, 0)


async def test_owner_and_application_role_are_rejected_as_maintenance(lab: MaintenanceLab) -> None:
    # The real fixture app role has no maintenance DELETE grants after normal-role hardening.
    wrong_role = PostgresDetectionMaintenanceStore(lab.application._pool)
    with pytest.raises(DetectionStoreError):
        await wrong_role.health_check()
    admin = await asyncpg.connect(lab.admin_dsn)
    try:
        await admin.execute(f'ALTER TABLE security_retention_receipts OWNER TO "{lab.role}"')
    finally:
        await admin.close()
    with pytest.raises(DetectionStoreError, match="non-owner"):
        await lab.operator.health_check()


@pytest.mark.parametrize("limit", ["MAX_REPLAY_RECORDS", "MAX_RETENTION_RECEIPTS"])
async def test_prune_capacity_refusal_is_atomic(lab: MaintenanceLab, monkeypatch: pytest.MonkeyPatch, limit: str) -> None:
    envelope, archive, original = await archived_case(lab)
    monkeypatch.setattr(module, limit, 0)
    async with lab.operator.lock("acme"):
        with pytest.raises(DetectionLimitError):
            await lab.operator.prune("acme", envelope, archive, lab.now)
    assert await lab.operator.snapshot("acme") == original and await ledger_counts(lab) == (0, 0)


async def test_failure_after_delete_rolls_back_tombs_rows_and_receipt_even_if_caught(lab: MaintenanceLab, monkeypatch: pytest.MonkeyPatch) -> None:
    envelope, archive, original = await archived_case(lab)

    async def reject_receipt(*args: object) -> None:
        raise DetectionStoreError("simulated receipt persistence refusal")

    monkeypatch.setattr(lab.operator, "_append_receipt", reject_receipt)
    async with lab.operator.lock("acme"):
        with pytest.raises(DetectionStoreError, match="receipt persistence"):
            await lab.operator.prune("acme", envelope, archive, lab.now)
        assert await lab.operator.snapshot("acme") == original
    assert await ledger_counts(lab) == (0, 0)


@pytest.mark.parametrize("limit,value", [("MAX_EVENTS_PER_ORGANIZATION", 1), ("MAX_RETAINED_BYTES", 1), ("MAX_RETENTION_RECEIPTS", 1)])
async def test_restore_row_byte_and_receipt_capacities_rollback_without_touching_ledgers(lab: MaintenanceLab, monkeypatch: pytest.MonkeyPatch, limit: str, value: int) -> None:
    envelope, archive, _ = await archived_case(lab)
    async with lab.operator.lock("acme"):
        await lab.operator.prune("acme", envelope, archive, lab.now)
    monkeypatch.setattr(module, limit, value)
    async with lab.operator.lock("acme"):
        with pytest.raises(DetectionLimitError):
            await lab.operator.restore("acme", envelope, archive, lab.now)
    assert await lab.operator.snapshot("acme") == DetectionSnapshot() and await ledger_counts(lab) == (2, 1)


async def test_restore_cannot_recreate_deleted_inventory_asset_or_overwrite_newer_case(lab: MaintenanceLab) -> None:
    envelope, archive, _ = await archived_case(lab)
    async with lab.operator.lock("acme"):
        await lab.operator.prune("acme", envelope, archive, lab.now)
        await lab.operator.restore("acme", envelope, archive, lab.now)
    closed = (await lab.operator.snapshot("acme")).incidents[0]
    async with lab.application.lock("acme"):
        await lab.application.commit("acme", (), (), (closed.model_copy(update={"version": 4, "assignee": "later-reviewer"}),))
    current = await lab.operator.snapshot("acme")
    async with lab.operator.lock("acme"):
        with pytest.raises(DetectionConflictError, match="newer incident"):
            await lab.operator.restore("acme", envelope, archive, lab.now)
    assert await lab.operator.snapshot("acme") == current
    # A fresh archive may retire the updated closed case; recovery still needs inventory.
    fresh = build_archive(current, "acme", lab.now - timedelta(days=8), lab.now)
    _, updated = decode_archive(fresh.model_dump_json().encode(), "acme")
    async with lab.operator.lock("acme"):
        await lab.operator.prune("acme", fresh, updated, lab.now)
    await lab.inventory.delete_asset("acme", lab.asset_id)
    async with lab.operator.lock("acme"):
        with pytest.raises(DetectionConflictError, match="inventory"):
            await lab.operator.restore("acme", fresh, updated, lab.now)
    assert await lab.operator.snapshot("acme") == DetectionSnapshot()


async def test_rls_demands_explicit_maintenance_guc_and_never_widens_tenant(lab: MaintenanceLab) -> None:
    _, _, original = await archived_case(lab)
    async with lab.operator.lock("acme"):
        conn = lab.operator.connection_for_inventory("acme")
        assert conn is not None
        assert await conn.execute("DELETE FROM security_events WHERE organization_id='acme'") == "DELETE 0"
        assert await conn.fetchval("SELECT count(*) FROM security_events WHERE organization_id='foreign'") == 0
        with pytest.raises(asyncpg.PostgresError):
            async with conn.transaction():
                await conn.execute("INSERT INTO security_replay_tombstones (organization_id,event_id,collector_id,content_sha256,archived_at) VALUES ('acme',$1,$2,$3,$4)",
                                   original.events[0].event.event_id, COLLECTOR, original.events[0].content_sha256, lab.now)
    assert await lab.operator.snapshot("acme") == original and await ledger_counts(lab) == (0, 0)


async def test_cancelled_prune_keeps_all_evidence_and_no_partial_ledger(lab: MaintenanceLab, monkeypatch: pytest.MonkeyPatch) -> None:
    envelope, archive, original = await archived_case(lab)
    reached_receipt = asyncio.Event()

    async def pause(*args: object) -> None:
        reached_receipt.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(lab.operator, "_append_receipt", pause)

    async def prune() -> None:
        async with lab.operator.lock("acme"):
            await lab.operator.prune("acme", envelope, archive, lab.now)

    task = asyncio.create_task(prune())
    await asyncio.wait_for(reached_receipt.wait(), timeout=5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert await lab.operator.snapshot("acme") == original and await ledger_counts(lab) == (0, 0)


@pytest.mark.parametrize("action", ["prune", "restore"])
async def test_conflicting_replay_binding_is_never_rewritten_by_maintenance(lab: MaintenanceLab, action: str) -> None:
    envelope, archive, original = await archived_case(lab)
    if action == "restore":
        async with lab.operator.lock("acme"):
            await lab.operator.prune("acme", envelope, archive, lab.now)
    admin = await asyncpg.connect(lab.admin_dsn)
    try:
        if action == "prune":
            await admin.execute("INSERT INTO security_replay_tombstones (organization_id,event_id,collector_id,content_sha256,archived_at) "
                                "VALUES ('acme',$1,$2,$3,$4)", original.events[0].event.event_id, COLLECTOR, "b" * 64, lab.now)
        else:
            await admin.execute("UPDATE security_replay_tombstones SET content_sha256=$2 WHERE organization_id='acme' AND event_id=$1",
                                original.events[0].event.event_id, "b" * 64)
    finally:
        await admin.close()
    before = await lab.operator.snapshot("acme")
    counts = await ledger_counts(lab)
    async with lab.operator.lock("acme"):
        with pytest.raises(DetectionConflictError, match="immutable replay binding"):
            await getattr(lab.operator, action)("acme", envelope, archive, lab.now)
    assert await lab.operator.snapshot("acme") == before and await ledger_counts(lab) == counts


async def test_incomplete_delete_policy_rolls_back_retirement_and_never_issues_false_receipt(lab: MaintenanceLab) -> None:
    envelope, archive, original = await archived_case(lab)
    admin = await asyncpg.connect(lab.admin_dsn)
    try:
        await admin.execute("DROP POLICY archived_retention_delete ON security_events")
    finally:
        await admin.close()
    async with lab.operator.lock("acme"):
        with pytest.raises(DetectionConflictError, match="complete archived selection"):
            await lab.operator.prune("acme", envelope, archive, lab.now)
        assert await lab.operator.snapshot("acme") == original
    assert await ledger_counts(lab) == (0, 0)
