"""Plans, entitlements and metering: fail closed, idempotent, tenant-scoped, no invented prices."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone
from decimal import Decimal

import pytest

from art_sim.billing import (
    DecisionReason,
    EntitlementService,
    InMemoryUsageLedger,
    Metric,
    Plan,
    QuotaExceededError,
    Subscription,
    SubscriptionRegistry,
    SubscriptionStatus,
    UsageEvent,
    billing_period,
)

ANCHOR = datetime(2026, 1, 15, 9, 30, tzinfo=UTC)


class _Clock:
    def __init__(self, now: datetime) -> None:
        self.now = now

    def __call__(self) -> datetime:
        return self.now


def _service(clock: _Clock, *, registry: SubscriptionRegistry | None = None, plans: tuple[Plan, ...] | None = None):  # type: ignore[no-untyped-def]
    starter = Plan("starter", "Starter", {Metric.SIMULATION_RUN: 2}, frozenset({"choke_points"}))
    team = Plan("team", "Team", {Metric.SIMULATION_RUN: None, Metric.EXPOSURE_ANALYSIS: 5},
                frozenset(), Decimal("99.00"), "EUR")
    reg = registry or SubscriptionRegistry(
        [Subscription("acme", "starter", ANCHOR), Subscription("globex", "team", ANCHOR)]
    )
    return EntitlementService(plans or (starter, team), reg, InMemoryUsageLedger(), clock)


def test_billing_period_anchors_on_day_and_rolls_over_year_end() -> None:
    assert billing_period(ANCHOR, datetime(2026, 1, 15, 9, 30, tzinfo=UTC)) == (
        ANCHOR, datetime(2026, 2, 15, 9, 30, tzinfo=UTC))
    # one second before the boundary is still the previous period
    assert billing_period(ANCHOR, datetime(2026, 2, 15, 9, 29, 59, tzinfo=UTC))[0] == ANCHOR
    start, end = billing_period(ANCHOR, datetime(2026, 12, 20, tzinfo=UTC))
    assert (start, end) == (datetime(2026, 12, 15, 9, 30, tzinfo=UTC), datetime(2027, 1, 15, 9, 30, tzinfo=UTC))
    with pytest.raises(ValueError, match="precedes"):
        billing_period(ANCHOR, datetime(2025, 1, 1, tzinfo=UTC))


async def test_quota_is_a_hard_cap_per_period_and_resets_next_period() -> None:
    clock = _Clock(datetime(2026, 3, 20, tzinfo=UTC))
    svc = _service(clock)
    assert await svc.consume("acme", Metric.SIMULATION_RUN, "run-1")
    assert await svc.consume("acme", Metric.SIMULATION_RUN, "run-2")
    decision = await svc.check("acme", Metric.SIMULATION_RUN)
    assert not decision.allowed and decision.reason is DecisionReason.QUOTA_EXCEEDED
    assert decision.used == 2 and decision.limit == 2 and decision.remaining == 0
    with pytest.raises(QuotaExceededError):
        await svc.consume("acme", Metric.SIMULATION_RUN, "run-3")
    clock.now = datetime(2026, 4, 16, tzinfo=UTC)  # next billing period
    assert await svc.consume("acme", Metric.SIMULATION_RUN, "run-3")


async def test_a_batch_that_would_exceed_the_quota_is_refused_whole() -> None:
    svc = _service(_Clock(datetime(2026, 3, 20, tzinfo=UTC)))
    assert not (await svc.check("acme", Metric.SIMULATION_RUN, 3)).allowed
    assert (await svc.check("acme", Metric.SIMULATION_RUN, 2)).allowed
    assert (await svc.check("acme", Metric.SIMULATION_RUN, 2)).used == 0  # check never records


async def test_replayed_event_is_idempotent_even_when_the_quota_is_exhausted() -> None:
    svc = _service(_Clock(datetime(2026, 3, 20, tzinfo=UTC)))
    assert await svc.consume("acme", Metric.SIMULATION_RUN, "run-1") is True
    assert await svc.consume("acme", Metric.SIMULATION_RUN, "run-2") is True
    assert await svc.consume("acme", Metric.SIMULATION_RUN, "run-1") is False  # not charged, not refused
    assert (await svc.check("acme", Metric.SIMULATION_RUN)).used == 2


async def test_tenants_are_isolated_and_event_ids_are_scoped_per_organization() -> None:
    svc = _service(_Clock(datetime(2026, 3, 20, tzinfo=UTC)))
    assert await svc.consume("acme", Metric.SIMULATION_RUN, "shared-id")
    assert await svc.consume("globex", Metric.SIMULATION_RUN, "shared-id")  # same id, different tenant
    assert (await svc.check("acme", Metric.SIMULATION_RUN)).used == 1
    assert (await svc.check("globex", Metric.SIMULATION_RUN)).used == 1


async def test_fail_closed_without_subscription_or_plan_coverage() -> None:
    clock = _Clock(datetime(2026, 3, 20, tzinfo=UTC))
    svc = _service(clock)
    assert (await svc.check("nobody", Metric.SIMULATION_RUN)).reason is DecisionReason.NO_SUBSCRIPTION
    not_in_plan = await svc.check("acme", Metric.EXPOSURE_ANALYSIS)
    assert not not_in_plan.allowed and not_in_plan.reason is DecisionReason.NOT_IN_PLAN
    unlimited = await svc.check("globex", Metric.SIMULATION_RUN, 10_000)
    assert unlimited.allowed and unlimited.remaining is None
    reg = SubscriptionRegistry([Subscription("acme", "ghost-plan", ANCHOR)])
    assert (await _service(clock, registry=reg).check("acme", Metric.SIMULATION_RUN)).reason is (
        DecisionReason.SUBSCRIPTION_INACTIVE)
    reg = SubscriptionRegistry([Subscription("acme", "starter", ANCHOR, SubscriptionStatus.SUSPENDED)])
    assert not (await _service(clock, registry=reg).check("acme", Metric.SIMULATION_RUN)).allowed
    reg = SubscriptionRegistry([Subscription("acme", "starter", datetime(2027, 1, 1, tzinfo=UTC))])
    assert not (await _service(clock, registry=reg).check("acme", Metric.SIMULATION_RUN)).allowed  # not started


async def test_development_default_plan_is_opt_in_only() -> None:
    clock = _Clock(datetime(2026, 3, 20, tzinfo=UTC))
    assert not (await _service(clock).check("anyone", Metric.SIMULATION_RUN)).allowed
    dev = SubscriptionRegistry(development_default_plan_id="team")
    assert (await _service(clock, registry=dev).check("anyone", Metric.SIMULATION_RUN)).allowed


def test_features_follow_the_plan_and_status() -> None:
    svc = _service(_Clock(datetime(2026, 3, 20, tzinfo=UTC)))
    assert svc.feature_enabled("acme", "choke_points")
    assert not svc.feature_enabled("globex", "choke_points")
    assert not svc.feature_enabled("nobody", "choke_points")


async def test_summary_reports_unknown_price_as_unknown_and_never_zero() -> None:
    svc = _service(_Clock(datetime(2026, 3, 20, tzinfo=UTC)))
    await svc.consume("acme", Metric.SIMULATION_RUN, "run-1")
    acme = await svc.summary("acme")
    assert acme["usage"] == {"simulation_run": {"used": 1, "limit": 2, "remaining": 1}}
    preview = acme["invoice_preview"]
    assert preview["amount"] is None and "unknown, not zero" in preview["basis"][0]
    team = (await svc.summary("globex"))["invoice_preview"]
    assert team["amount"] == "99.00" and team["currency"] == "EUR"
    assert "nothing was billed" in team["note"]
    assert acme["ledger_durable"] is False
    assert "No subscription" in (await svc.summary("nobody"))["note"]


@pytest.mark.parametrize("status", [SubscriptionStatus.SUSPENDED, SubscriptionStatus.CANCELLED])
async def test_summary_previews_nothing_for_an_inactive_subscription(status: SubscriptionStatus) -> None:
    reg = SubscriptionRegistry([Subscription("globex", "team", ANCHOR, status)])
    svc = _service(_Clock(datetime(2026, 3, 20, tzinfo=UTC)), registry=reg)
    preview = (await svc.summary("globex"))["invoice_preview"]
    assert preview["amount"] is None and preview["currency"] == "EUR"
    assert preview["basis"] == [f"subscription {status.value}: nothing would be billed"]


async def test_invalid_inputs_are_rejected() -> None:
    with pytest.raises(ValueError):
        Plan("", "x", {})
    with pytest.raises(ValueError):
        Plan("p", "x", {Metric.SIMULATION_RUN: -1})
    with pytest.raises(ValueError):
        Plan("p", "x", {}, monthly_price=Decimal(-1))
    with pytest.raises(ValueError):
        UsageEvent("e", "o", Metric.SIMULATION_RUN, 0, ANCHOR)
    with pytest.raises(ValueError):
        UsageEvent("e", "o", Metric.SIMULATION_RUN, 1, datetime(2026, 1, 1))  # noqa: DTZ001 - naive on purpose: it must be rejected
    with pytest.raises(ValueError):
        Subscription("o", "p", datetime(2026, 1, 31, tzinfo=UTC))  # day > 28
    with pytest.raises(ValueError):
        await _service(_Clock(ANCHOR)).check("acme", Metric.SIMULATION_RUN, 0)


@pytest.mark.parametrize("offset", [-12, -5, 0, 5, 14])
@pytest.mark.parametrize("anchor_day", [1, 15, 29, 31])
def test_billing_period_always_contains_now_across_offsets_and_month_ends(offset: int, anchor_day: int) -> None:
    anchor = datetime(2026, 1, anchor_day, 0, 0, tzinfo=timezone(timedelta(hours=offset)))
    for month, day in ((1, 31), (2, 28), (2, 1), (3, 1), (3, 31), (12, 31)):
        for hour in (0, 12, 20, 23):
            now = datetime(2026, month, day, hour, 59, tzinfo=UTC)
            if now < anchor:
                continue
            start, end = billing_period(anchor, now)
            assert start <= now < end
    # the reported case: already Feb 1 at +05, so Jan 1..Feb 1 would leave now outside
    plus5 = datetime(2026, 1, 1, tzinfo=timezone(timedelta(hours=5)))
    start, end = billing_period(plus5, datetime(2026, 1, 31, 20, 0, tzinfo=UTC))
    assert (start, end) == (plus5.replace(month=2), plus5.replace(month=3))
