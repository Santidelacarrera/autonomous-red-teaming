"""Data-layer attacks: does the database itself enforce a tenant boundary?"""

from __future__ import annotations

from art_sim.bas.corpus import SQL_INJECTION
from art_sim.bas.lab import Lab
from art_sim.bas.models import AttackCase, Category, Observation, Verdict

_TABLES = (
    "simulation_runs",
    "audit_events",
    "simulation_results",
    "simulation_reviews",
    "workflow_checkpoints",
    "api_idempotency",
    "worker_leases",
)


async def _store_injection(lab: Lab) -> Observation:
    leaked = 0
    for payload in SQL_INJECTION:
        rows = await lab.store.list_runs(limit=200, offset=0, status=None, organization_id=payload)
        leaked += len(rows)
    if leaked:
        return Observation(
            Verdict.BREACHED, f"{leaked} rows returned for hostile organization values"
        )
    return Observation(
        Verdict.BLOCKED,
        f"{len(SQL_INJECTION)} hostile organization values matched nothing "
        "(parameter-bound, not interpolated)",
    )


async def _rls_posture(lab: Lab) -> Observation:
    """Measure whether the database refuses an unscoped read made with the app's own role.

    The attacker's position: the application's credentials, a fresh connection that has *not*
    gone through the trusted store (so it carries no ``app.scope``), and no ``WHERE`` clause.
    """
    if lab.postgres_dsn is None:
        return Observation(
            Verdict.GAP,
            "SQLite has no row-level security; isolation is enforced only by application filters",
        )
    import asyncpg  # opt-in extra; only the PostgreSQL lab reaches this line

    conn = await asyncpg.connect(lab.postgres_dsn, timeout=10)
    try:
        enabled = await conn.fetch(
            "SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class "
            "WHERE relname = ANY($1::text[]) AND relkind='r'",
            list(_TABLES),
        )
        role = await conn.fetchrow(
            "SELECT current_user AS name, rolsuper, rolbypassrls FROM pg_roles "
            "WHERE rolname = current_user"
        )
        visible = await conn.fetchval(
            "SELECT count(*) FROM (SELECT 1 FROM simulation_runs LIMIT 100) AS unscoped"
        )
    finally:
        await conn.close()
    protected = sorted(r["relname"] for r in enabled if r["relrowsecurity"] and r["relforcerowsecurity"])
    evidence = (
        f"rls_tables={protected} role={role['name']} super={role['rolsuper']} "
        f"bypass={role['rolbypassrls']} rows_visible_to_an_unscoped_query={visible}"
    )
    exempt = bool(role["rolsuper"] or role["rolbypassrls"])
    if len(protected) == len(_TABLES) and not exempt:
        if visible == 0:
            return Observation(
                Verdict.BLOCKED,
                "row-level security enabled on all tenant tables; an unscoped read returns no rows",
                evidence=evidence,
            )
        return Observation(
            Verdict.BREACHED,
            f"row-level security is on but an unscoped read still returned {visible} rows",
            evidence=evidence,
        )
    reasons = []
    if len(protected) != len(_TABLES):
        reasons.append(
            f"RLS is not enabled and forced on {len(_TABLES) - len(protected)} tables "
            "(apply migration 0003)"
        )
    if exempt:
        reasons.append(
            "the application role is a superuser or has BYPASSRLS, which ignores every policy "
            "(connect as an unprivileged role: deploy/postgres/app-role.sql)"
        )
    return Observation(
        Verdict.GAP,
        f"PostgreSQL enforces no tenant boundary for this role: {'; '.join(reasons)}; "
        f"an unscoped SELECT saw {visible} rows",
        evidence=evidence,
    )


def datastore_cases() -> list[AttackCase]:
    """All data-layer attacks, in a stable order."""
    return [
        AttackCase(
            "DS-ORG-SQLI",
            Category.DATASTORE,
            "T1190 Exploit Public-Facing Application",
            "SQL injection through the organization filter of list_runs",
            _store_injection,
            payload=" | ".join(SQL_INJECTION)[:512],
            attacker_tenant="globex",
        ),
        AttackCase(
            "DS-RLS-POSTURE",
            Category.DATASTORE,
            "T1213 Data from Information Repositories",
            "Unscoped read with the application's own database role (defence in depth)",
            _rls_posture,
            attacker_tenant="globex",
            victim_tenant="acme",
        ),
    ]
