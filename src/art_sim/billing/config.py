"""Operator-supplied plans and subscriptions, loaded from two bounded, strictly validated JSON files.

The platform ships no prices, no plans and no subscriptions (see ``billing.examples`` for clearly
hypothetical ones). An operator who meters usage writes these files from their own commercial
records. Everything is rejected rather than coerced: unknown keys, wrong types, prices that are not
decimal strings, a subscription that references an unknown plan, an anchor day above 28.

``ART_BILLING_PLANS_PATH`` and ``ART_BILLING_SUBSCRIPTIONS_PATH`` must be set together or not at all.
"""

from __future__ import annotations

import json
import os
from datetime import datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

from art_sim.billing.models import (
    AssetPriceTier,
    BillingInterval,
    Metric,
    Plan,
    Subscription,
    SubscriptionStatus,
)
from art_sim.domain.exceptions import ConfigurationError

MAX_FILE_BYTES = 1_048_576
MAX_PLANS = 50
MAX_SUBSCRIPTIONS = 10_000

_PLAN_KEYS = {"plan_id", "name", "limits", "features", "monthly_price", "currency", "annual_discount_percent", "asset_price_tiers"}
_SUB_KEYS = {"organization_id", "plan_id", "period_anchor", "status", "interval", "discount_percent"}


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def _invalid_constant(value: str) -> None:
    raise ValueError("nonfinite JSON number")


def _load(path: Path, root_key: str, maximum: int) -> list[dict[str, Any]]:
    try:
        with path.open("rb") as stream:
            raw = stream.read(MAX_FILE_BYTES + 1)
    except OSError as exc:
        raise ConfigurationError(f"billing file {path.name} is not readable") from exc
    if len(raw) > MAX_FILE_BYTES:
        raise ConfigurationError(f"billing file {path.name} exceeds {MAX_FILE_BYTES} bytes")
    try:
        document = json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_invalid_constant)
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise ConfigurationError(f"billing file {path.name} is not valid JSON") from exc
    if not isinstance(document, dict) or set(document) != {root_key}:
        raise ConfigurationError(f"billing file {path.name} must be an object with the single key {root_key!r}")
    items = document[root_key]
    if not isinstance(items, list) or not items or len(items) > maximum or not all(isinstance(i, dict) for i in items):
        raise ConfigurationError(f"{root_key!r} must be a non-empty list of at most {maximum} objects")
    return items


def _decimal(value: object, field: str) -> Decimal:
    if not isinstance(value, str):
        raise ConfigurationError(f"{field} must be a decimal string, never a JSON number")
    try:
        parsed = Decimal(value)
    except InvalidOperation as exc:
        raise ConfigurationError(f"{field} is not a decimal") from exc
    if not parsed.is_finite():
        raise ConfigurationError(f"{field} must be finite")
    return parsed


def _tier_bound(value: object) -> int | None:
    # int() would silently turn 99.9, true or "500" into a different price boundary.
    if value is not None and (not isinstance(value, int) or isinstance(value, bool)):
        raise ConfigurationError("asset tier up_to must be an integer or null (no upper bound)")
    return value


def _string(value: object, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ConfigurationError(f"{field} must be a non-empty string")
    return value


def _tiers(value: object) -> tuple[AssetPriceTier, ...]:
    if not isinstance(value, list):
        raise ConfigurationError("asset_price_tiers must be a list")
    result = []
    for tier in value:
        if not isinstance(tier, dict) or set(tier) != {"up_to", "unit_price"}:
            raise ConfigurationError("asset tiers require exactly up_to and unit_price")
        result.append(AssetPriceTier(
            up_to=_tier_bound(tier["up_to"]),
            unit_price=_decimal(tier["unit_price"], "asset tier unit_price"),
        ))
    return tuple(result)


def _plan(item: dict[str, Any]) -> Plan:
    unknown = set(item) - _PLAN_KEYS
    if unknown:
        raise ConfigurationError("unknown plan field(s)")
    try:
        limits_raw = item["limits"]
        if not isinstance(limits_raw, dict):
            raise ConfigurationError("limits must be an object")
        limits: dict[Metric, int | None] = {}
        for key, value in limits_raw.items():
            if value is not None and (not isinstance(value, int) or isinstance(value, bool)):
                raise ConfigurationError("plan limits must be integers or null (unlimited)")
            limits[Metric(key)] = value
        features = item.get("features", [])
        if not isinstance(features, list) or not all(isinstance(f, str) and f for f in features):
            raise ConfigurationError("features must be a list of non-empty strings")
        price = item.get("monthly_price")
        tiers = _tiers(item.get("asset_price_tiers", []))
        return Plan(
            plan_id=_string(item["plan_id"], "plan_id"),
            name=_string(item["name"], "name"),
            limits=limits,
            features=frozenset(features),
            monthly_price=None if price is None else _decimal(price, "monthly_price"),
            currency=_string(item.get("currency", "USD"), "currency"),
            annual_discount_percent=_decimal(item.get("annual_discount_percent", "0"), "annual_discount_percent"),
            asset_price_tiers=tiers,
        )
    except (KeyError, ValueError, TypeError) as exc:
        raise ConfigurationError("invalid plan configuration") from exc


def _subscription(item: dict[str, Any]) -> Subscription:
    unknown = set(item) - _SUB_KEYS
    if unknown:
        raise ConfigurationError("unknown subscription field(s)")
    try:
        return Subscription(
            organization_id=_string(item["organization_id"], "organization_id"),
            plan_id=_string(item["plan_id"], "plan_id"),
            period_anchor=datetime.fromisoformat(_string(item["period_anchor"], "period_anchor")),
            status=SubscriptionStatus(item.get("status", "active")),
            interval=BillingInterval(item.get("interval", "monthly")),
            discount_percent=_decimal(item.get("discount_percent", "0"), "discount_percent"),
        )
    except (KeyError, ValueError, TypeError) as exc:
        raise ConfigurationError("invalid subscription configuration") from exc


def load_plans(path: Path) -> tuple[Plan, ...]:
    plans = tuple(_plan(item) for item in _load(path, "plans", MAX_PLANS))
    if len({p.plan_id for p in plans}) != len(plans):
        raise ConfigurationError("duplicate plan_id")
    return plans


def load_subscriptions(path: Path, plans: tuple[Plan, ...]) -> tuple[Subscription, ...]:
    subscriptions = tuple(_subscription(item) for item in _load(path, "subscriptions", MAX_SUBSCRIPTIONS))
    known = {p.plan_id for p in plans}
    if len({s.organization_id for s in subscriptions}) != len(subscriptions):
        raise ConfigurationError("duplicate organization_id in subscriptions")
    missing = sorted({s.plan_id for s in subscriptions} - known)
    if missing:
        raise ConfigurationError(f"subscriptions reference unknown plan(s): {missing}")
    return subscriptions


def billing_files_from_environment() -> tuple[tuple[Plan, ...], tuple[Subscription, ...]] | None:
    """``None`` when billing is not configured; both files or neither, otherwise a loud error."""
    plans_path = os.getenv("ART_BILLING_PLANS_PATH")
    subs_path = os.getenv("ART_BILLING_SUBSCRIPTIONS_PATH")
    if not plans_path and not subs_path:
        return None
    if not plans_path or not subs_path:
        raise ConfigurationError("ART_BILLING_PLANS_PATH and ART_BILLING_SUBSCRIPTIONS_PATH must be set together")
    plans = load_plans(Path(plans_path))
    return plans, load_subscriptions(Path(subs_path), plans)
