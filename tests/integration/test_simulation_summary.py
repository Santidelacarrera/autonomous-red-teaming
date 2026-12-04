"""Aggregate reporting is also isolated by PostgreSQL RLS, using an unprivileged role."""

import pytest

from art_sim.adapters import postgres_store as module
from art_sim.adapters.postgres_store import PostgresOperationalStore, create_coordinator_pool
from art_sim.platform.models import SimulationRun, SimulationRunStatus
from art_sim.platform.summary import POSTGRES_SUMMARY
from art_sim.remediation.models import VerificationStatus

pytest_plugins = ["pg_role_plugin"]


async def test_tenant_aggregate_and_rls_survive_a_missing_where_filter(
    rls_database: tuple[str, str], monkeypatch: pytest.MonkeyPatch,
) -> None:
    pool = await create_coordinator_pool(rls_database[1], min_size=1, max_size=2)
    adapter = PostgresOperationalStore(pool)
    try:
        for tenant, before, after in (("acme", 20, 50), ("foreign", 100, 0)):
            await adapter.create_run(SimulationRun(
                scenario_id="shadow-demo", graph_version="v1", workflow_version="v1", created_by="test",
                organization_id=tenant, status=SimulationRunStatus.SUCCEEDED,
                risk_before=before, risk_after=after, verification_status=VerificationStatus.VERIFIED,
            ))
        for remove_filter in (False, True):
            if remove_filter:
                monkeypatch.setattr(module, "POSTGRES_SUMMARY", POSTGRES_SUMMARY.replace(
                    "organization_id = $1", "$1::text IS NOT NULL",
                ))
            summary = await adapter.simulation_summary("acme")
            assert summary.total == summary.verified_comparisons == 1
            assert summary.average_risk_before == 20
            assert summary.average_risk_after == 50
            assert summary.average_risk_reduction == -30
            empty = await adapter.simulation_summary("empty")
            assert empty.total == 0 and empty.average_risk_reduction is None
    finally:
        await adapter.close()
