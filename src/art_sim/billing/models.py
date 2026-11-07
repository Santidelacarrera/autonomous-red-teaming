"""Plans, subscriptions and usage events for SaaS metering.

Nothing here talks to a payment provider and nothing here invents prices: a plan without a
configured price reports its charge as unknown, never as zero.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal
from enum import StrEnum


class Metric(StrEnum):
    """Countable platform actions."""

    SIMULATION_RUN = "simulation_run"
    EXPOSURE_ANALYSIS = "exposure_analysis"


class SubscriptionStatus(StrEnum):
    ACTIVE = "active"
    SUSPENDED = "suspended"
    CANCELLED = "cancelled"


class DecisionReason(StrEnum):
    """Why an entitlement check was allowed or denied (stable, machine-readable)."""

    ALLOWED = "allowed"
    NO_SUBSCRIPTION = "no_subscription"
    SUBSCRIPTION_INACTIVE = "subscription_inactive"
    NOT_IN_PLAN = "not_in_plan"
    QUOTA_EXCEEDED = "quota_exceeded"


@dataclass(frozen=True, slots=True)
class Plan:
    """An operator-defined plan.

    ``limits`` maps a metric to its per-period hard cap: an absent metric is not included in
    the plan (denied), ``None`` is unlimited. ``monthly_price`` of ``None`` means *not
    configured* and is reported as unknown.
    """

    plan_id: str
    name: str
    limits: Mapping[Metric, int | None]
    features: frozenset[str] = frozenset()
    monthly_price: Decimal | None = None
    currency: str = "USD"

    def __post_init__(self) -> None:
        if not self.plan_id.strip():
            raise ValueError("plan_id must not be empty")
        if any(limit is not None and limit < 0 for limit in self.limits.values()):
            raise ValueError("limits must be non-negative or None (unlimited)")
        if self.monthly_price is not None and self.monthly_price < 0:
            raise ValueError("monthly_price must not be negative")


@dataclass(frozen=True, slots=True)
class Subscription:
    """An organization's plan and the anchor of its monthly billing periods."""

    organization_id: str
    plan_id: str
    period_anchor: datetime
    status: SubscriptionStatus = SubscriptionStatus.ACTIVE

    def __post_init__(self) -> None:
        if self.period_anchor.tzinfo is None:
            raise ValueError("period_anchor must be timezone-aware")
        if self.period_anchor.day > 28:
            raise ValueError("period_anchor day must be <= 28 so every month has the same anchor day")


@dataclass(frozen=True, slots=True)
class UsageEvent:
    """One idempotent unit of usage; ``event_id`` is unique per organization."""

    event_id: str
    organization_id: str
    metric: Metric
    quantity: int
    occurred_at: datetime

    def __post_init__(self) -> None:
        if self.quantity <= 0:
            raise ValueError("quantity must be positive")
        if not self.event_id.strip():
            raise ValueError("event_id must not be empty")
        if self.occurred_at.tzinfo is None:
            raise ValueError("occurred_at must be timezone-aware")


@dataclass(frozen=True, slots=True)
class EntitlementDecision:
    """Outcome of an entitlement check with the numbers behind it."""

    allowed: bool
    reason: DecisionReason
    metric: Metric
    used: int
    limit: int | None
    requested: int
    period_start: datetime | None = None
    period_end: datetime | None = None

    @property
    def remaining(self) -> int | None:
        return None if self.limit is None else max(self.limit - self.used, 0)


class QuotaExceededError(Exception):
    """Raised when an action is not permitted by the organization's plan."""

    def __init__(self, decision: EntitlementDecision) -> None:
        super().__init__(f"Entitlement denied: {decision.reason.value}")
        self.decision = decision


@dataclass(frozen=True, slots=True)
class InvoicePreview:
    """A non-binding estimate. ``amount`` is ``None`` when no price is configured."""

    amount: Decimal | None
    currency: str
    note: str = field(default="preview only: nothing was billed or sent to a payment provider")
