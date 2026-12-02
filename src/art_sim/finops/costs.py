"""Cost model, Kubecost allocation parser and double-count-free attribution.

Cost kinds are never mixed silently:

* ``MEASURED``  — read from Kubecost for an observed window (real, historical).
* ``PROJECTED`` — a monthly extrapolation of a MEASURED value (``measured / window_days * 30``).
* ``ESTIMATED`` — supplied by an operator/catalog; the source is recorded.

The Kubecost parser targets the documented ``/model/allocation`` response shape and is verified
only against fixtures: until it is exercised against a live Kubecost it is an adapter, not a
proven integration (see docs/finops.md).
"""

from __future__ import annotations

import json
import math
from collections.abc import Mapping
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from enum import StrEnum
from uuid import UUID

MAX_ALLOCATIONS = 100_000
_CENT = Decimal("0.01")


class CostKind(StrEnum):
    """Provenance of a monetary figure."""

    MEASURED = "measured"
    PROJECTED = "projected"
    ESTIMATED = "estimated"


class CostError(ValueError):
    """Malformed cost input."""


@dataclass(frozen=True, slots=True)
class Money:
    """USD amount with provenance."""

    amount: Decimal
    kind: CostKind
    source: str

    def __post_init__(self) -> None:
        if self.amount < 0:
            raise CostError("cost cannot be negative")


@dataclass(frozen=True, slots=True)
class Allocation:
    """One Kubecost allocation (namespace/deployment/...) over a window."""

    key: str
    total_cost: Decimal
    window_days: Decimal

    def measured(self) -> Money:
        return Money(self.total_cost, CostKind.MEASURED, f"kubecost:{self.key}")

    def monthly_projection(self) -> Money:
        if self.window_days <= 0:
            raise CostError("window must be positive to project")
        return Money(
            (self.total_cost / self.window_days * 30).quantize(_CENT),
            CostKind.PROJECTED,
            f"kubecost:{self.key}:30d-projection",
        )


def parse_kubecost_allocation(raw: bytes | str) -> dict[str, Allocation]:
    """Parse a Kubecost ``/model/allocation`` response into allocations keyed by name."""
    try:
        doc = json.loads(raw)
    except (json.JSONDecodeError, TypeError) as exc:
        raise CostError("Kubecost response is not valid JSON") from exc
    if not isinstance(doc, dict) or doc.get("code") not in (200, None):
        raise CostError("Kubecost response reports an error")
    sets = doc.get("data")
    if not isinstance(sets, list):
        raise CostError("Kubecost response has no 'data' list")
    result: dict[str, Allocation] = {}
    for window_set in sets:
        if not isinstance(window_set, dict) or len(window_set) > MAX_ALLOCATIONS:
            raise CostError("Kubecost allocation set is malformed or oversized")
        for key, item in window_set.items():
            if key.startswith("__"):  # __idle__ / __unmounted__ are not workloads
                continue
            if not isinstance(item, dict):
                raise CostError(f"allocation {key!r} is not an object")
            minutes = _decimal(item.get("minutes"), f"{key}.minutes")
            allocation = Allocation(
                key=key,
                total_cost=_decimal(item.get("totalCost"), f"{key}.totalCost"),
                window_days=minutes / Decimal(1440),
            )
            if key in result:
                raise CostError(f"allocation {key!r} appears more than once")
            result[key] = allocation
    return result


def _decimal(value: object, field: str) -> Decimal:
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        raise CostError(f"{field} is missing or not numeric")
    try:
        number = Decimal(str(value))
    except InvalidOperation as exc:
        raise CostError(f"{field} is not numeric") from exc
    if not number.is_finite() or number < 0:
        raise CostError(f"{field} must be a finite non-negative number")
    return number


@dataclass(frozen=True, slots=True)
class AttributedCost:
    """Cost attributed to one asset, with the share that made it shared."""

    asset_id: UUID
    allocation_key: str
    amount: Decimal
    share: Decimal
    shared_with: int
    window_days: Decimal

    def measured(self) -> Money:
        """The attributed spend actually observed over the Kubecost window."""
        return Money(self.amount, CostKind.MEASURED, f"kubecost:{self.allocation_key}")

    def monthly_projection(self) -> Money:
        """30-day extrapolation of the measured spend; always labelled PROJECTED."""
        if self.window_days <= 0:
            raise CostError("window must be positive to project")
        return Money(
            (self.amount / self.window_days * 30).quantize(_CENT),
            CostKind.PROJECTED,
            f"kubecost:{self.allocation_key}:30d-projection",
        )


def attribute_costs(
    allocations: Mapping[str, Allocation],
    asset_to_allocation: Mapping[UUID, str],
    *,
    weights: Mapping[UUID, Decimal] | None = None,
) -> dict[UUID, AttributedCost]:
    """Split each allocation across the assets mapped to it so no spend is counted twice.

    Invariant (tested): for every allocation, the attributed amounts are never negative and sum
    exactly to its cent-rounded total. The leftover cents go to the largest fractional shares
    (largest-remainder method), ties to the first asset in deterministic (UUID-string) order. Assets with
    no mapping, or mapped to an allocation absent from the data, get NO entry - callers must
    treat that as "no cost data", never as zero.
    """
    by_allocation: dict[str, list[UUID]] = {}
    for asset_id, key in asset_to_allocation.items():
        if key in allocations:
            by_allocation.setdefault(key, []).append(asset_id)
    result: dict[UUID, AttributedCost] = {}
    for key, asset_ids in by_allocation.items():
        ordered = sorted(asset_ids, key=str)
        raw_weights = [(weights or {}).get(a, Decimal(1)) for a in ordered]
        if any(w <= 0 for w in raw_weights):
            raise CostError("attribution weights must be positive")
        total_weight = sum(raw_weights, Decimal(0))
        cents = int(allocations[key].total_cost.quantize(_CENT) / _CENT)
        shares = [cents * w / total_weight for w in raw_weights]
        floors = [math.floor(s) for s in shares]
        # Hand the leftover cents (fewer than len(shares)) to the largest fractional parts.
        by_fraction = sorted(range(len(shares)), key=lambda i: (floors[i] - shares[i], i))
        for i in by_fraction[: cents - sum(floors)]:
            floors[i] += 1
        amounts = [Decimal(c) * _CENT for c in floors]
        for asset_id, weight, amount in zip(ordered, raw_weights, amounts, strict=True):
            result[asset_id] = AttributedCost(
                asset_id, key, amount, weight / total_weight, len(ordered), allocations[key].window_days
            )
    return result
