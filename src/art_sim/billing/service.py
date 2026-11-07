"""Entitlement checks and metering over a pluggable usage ledger."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from threading import Lock
from typing import Protocol

from art_sim.billing.models import (
    DecisionReason,
    EntitlementDecision,
    InvoicePreview,
    Metric,
    Plan,
    QuotaExceededError,
    Subscription,
    SubscriptionStatus,
    UsageEvent,
)


class UsageLedger(Protocol):
    """Append-only usage store. A production ledger must be durable and transactional."""

    def record(self, event: UsageEvent) -> bool:
        """Store the event; return False (and change nothing) if its id was already recorded."""

    def contains(self, organization_id: str, event_id: str) -> bool:
        """Whether this organization already recorded ``event_id``."""

    def total(self, organization_id: str, metric: Metric, start: datetime, end: datetime) -> int:
        """Sum quantities with ``start <= occurred_at < end`` for one organization."""


class InMemoryUsageLedger:
    """Process-local ledger for development and tests. Not durable: usage is lost on restart."""

    durable = False

    def __init__(self) -> None:
        self._events: dict[tuple[str, str], UsageEvent] = {}
        self._lock = Lock()

    def record(self, event: UsageEvent) -> bool:
        key = (event.organization_id, event.event_id)  # ids are scoped per tenant
        with self._lock:
            if key in self._events:
                return False
            self._events[key] = event
            return True

    def contains(self, organization_id: str, event_id: str) -> bool:
        with self._lock:
            return (organization_id, event_id) in self._events

    def total(self, organization_id: str, metric: Metric, start: datetime, end: datetime) -> int:
        with self._lock:
            return sum(
                e.quantity
                for e in self._events.values()
                if e.organization_id == organization_id
                and e.metric is metric
                and start <= e.occurred_at < end
            )


class SubscriptionRegistry:
    """Organization → subscription. There is no implicit default unless one is configured.

    ``development_default_plan_id`` exists only for the local composition root; production must
    leave it unset so an organization without a subscription is denied (fail closed).
    """

    def __init__(
        self,
        subscriptions: Iterable[Subscription] = (),
        *,
        development_default_plan_id: str | None = None,
        development_anchor: datetime | None = None,
    ) -> None:
        self._by_org = {s.organization_id: s for s in subscriptions}
        self._default_plan = development_default_plan_id
        self._anchor = development_anchor or datetime(2026, 1, 1, tzinfo=UTC)

    def get(self, organization_id: str) -> Subscription | None:
        found = self._by_org.get(organization_id)
        if found is not None or self._default_plan is None:
            return found
        return Subscription(organization_id, self._default_plan, self._anchor)


def billing_period(anchor: datetime, now: datetime) -> tuple[datetime, datetime]:
    """Monthly period ``[start, end)`` containing ``now``, anchored on ``anchor``'s day and time."""
    if now < anchor:
        raise ValueError("now precedes the subscription anchor")
    months = (now.year - anchor.year) * 12 + (now.month - anchor.month)
    start = _add_months(anchor, months)
    if start > now:
        months -= 1
        start = _add_months(anchor, months)
    return start, _add_months(anchor, months + 1)


def _add_months(moment: datetime, months: int) -> datetime:
    index = moment.year * 12 + (moment.month - 1) + months
    return moment.replace(year=index // 12, month=index % 12 + 1)


class EntitlementService:
    """Decide whether an organization may act, and record what it did."""

    def __init__(
        self,
        plans: Iterable[Plan],
        subscriptions: SubscriptionRegistry,
        ledger: UsageLedger,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._plans = {p.plan_id: p for p in plans}
        self._subscriptions = subscriptions
        self._ledger = ledger
        self._clock = clock
        self._lock = Lock()

    # ------------------------------------------------------------------ decisions
    def check(self, organization_id: str, metric: Metric, quantity: int = 1) -> EntitlementDecision:
        """Return the decision without recording anything. Unknown or inactive → denied."""
        if quantity <= 0:
            raise ValueError("quantity must be positive")
        sub = self._subscriptions.get(organization_id)

        def deny(reason: DecisionReason, used: int = 0, limit: int | None = 0,
                 window: tuple[datetime, datetime] | None = None) -> EntitlementDecision:
            return EntitlementDecision(
                False, reason, metric, used, limit, quantity,
                window[0] if window else None, window[1] if window else None,
            )

        if sub is None:
            return deny(DecisionReason.NO_SUBSCRIPTION)
        plan = self._plans.get(sub.plan_id)
        if plan is None or sub.status is not SubscriptionStatus.ACTIVE:
            return deny(DecisionReason.SUBSCRIPTION_INACTIVE)
        now = self._clock()
        if now < sub.period_anchor:
            return deny(DecisionReason.SUBSCRIPTION_INACTIVE)
        window = billing_period(sub.period_anchor, now)
        if metric not in plan.limits:
            return deny(DecisionReason.NOT_IN_PLAN, window=window)
        limit = plan.limits[metric]
        used = self._ledger.total(organization_id, metric, *window)
        if limit is not None and used + quantity > limit:
            return deny(DecisionReason.QUOTA_EXCEEDED, used, limit, window)
        return EntitlementDecision(True, DecisionReason.ALLOWED, metric, used, limit, quantity, *window)

    def require(self, organization_id: str, metric: Metric, quantity: int = 1) -> EntitlementDecision:
        """Raise :class:`QuotaExceededError` unless the action is permitted."""
        decision = self.check(organization_id, metric, quantity)
        if not decision.allowed:
            raise QuotaExceededError(decision)
        return decision

    def feature_enabled(self, organization_id: str, feature: str) -> bool:
        sub = self._subscriptions.get(organization_id)
        plan = self._plans.get(sub.plan_id) if sub else None
        return bool(sub and plan and sub.status is SubscriptionStatus.ACTIVE and feature in plan.features)

    # ------------------------------------------------------------------ metering
    def record(self, organization_id: str, metric: Metric, event_id: str, quantity: int = 1) -> bool:
        """Record usage idempotently. Returns False when ``event_id`` was already counted."""
        event = UsageEvent(event_id, organization_id, metric, quantity, self._clock())
        with self._lock:
            return self._ledger.record(event)

    def consume(self, organization_id: str, metric: Metric, event_id: str, quantity: int = 1) -> bool:
        """Check and record as one step; a replayed ``event_id`` is neither charged nor refused."""
        with self._lock:
            if self._ledger.contains(organization_id, event_id):
                return False  # idempotent replay, answered even if the quota is now exhausted
            self.require(organization_id, metric, quantity)
            return self._ledger.record(UsageEvent(event_id, organization_id, metric, quantity, self._clock()))

    def _period(self, organization_id: str) -> tuple[datetime, datetime] | None:
        sub = self._subscriptions.get(organization_id)
        if sub is None or self._clock() < sub.period_anchor:
            return None
        return billing_period(sub.period_anchor, self._clock())

    # ------------------------------------------------------------------ reporting
    def summary(self, organization_id: str) -> dict[str, object]:
        """Usage, limits and a non-binding invoice preview for the current period."""
        sub = self._subscriptions.get(organization_id)
        if sub is None:
            return {"organization_id": organization_id, "subscription": None,
                    "note": "No subscription: every metered action is denied."}
        plan = self._plans.get(sub.plan_id)
        window = self._period(organization_id)
        usage: dict[str, dict[str, int | None]] = {}
        if plan and window:
            for metric, limit in plan.limits.items():
                used = self._ledger.total(organization_id, metric, *window)
                usage[metric.value] = {
                    "used": used,
                    "limit": limit,
                    "remaining": None if limit is None else max(limit - used, 0),
                }
        preview = InvoicePreview(plan.monthly_price if plan else None, plan.currency if plan else "USD")
        return {
            "organization_id": organization_id,
            "subscription": {"plan_id": sub.plan_id, "status": sub.status.value},
            "period": {"start": window[0].isoformat(), "end": window[1].isoformat()} if window else None,
            "usage": usage,
            "features": sorted(plan.features) if plan else [],
            "invoice_preview": {
                "amount": None if preview.amount is None else str(preview.amount),
                "currency": preview.currency,
                "note": preview.note
                if preview.amount is not None
                else "no price configured for this plan: amount is unknown, not zero; " + preview.note,
            },
            "ledger_durable": bool(getattr(self._ledger, "durable", False)),
        }
