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


def _load(path: Path, root_key: str, maximum: int) -> list[dict[str, Any]]:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ConfigurationError(f"billing file {path.name} is not readable") from exc
    if len(raw) > MAX_FILE_BYTES:
        raise ConfigurationError(f"billing file {path.name} exceeds {MAX_FILE_BYTES} bytes")
    try:
        document = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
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


def _plan(item: dict[str, Any]) -> Plan:
    unknown = set(item) - _PLAN_KEYS
    if unknown:
        raise ConfigurationError(f"unknown plan field(s): {sorted(unknown)}")
    try:
        limits_raw = item["limits"]
        if not isinstance(limits_raw, dict):
            raise ConfigurationError("limits must be an object")
        limits: dict[Metric, int | None] = {}
        for key, value in limits_raw.items():
            if value is not None and (not isinstance(value, int) or isinstance(value, bool)):
                raise ConfigurationError(f"limit {key!r} must be an integer or null (unlimited)")
            limits[Metric(key)] = value
        features = item.get("features", [])
        if not isinstance(features, list) or not all(isinstance(f, str) and f for f in features):
            raise ConfigurationError("features must be a list of non-empty strings")
        price = item.get("monthly_price")
        tiers = tuple(
            AssetPriceTier(
                up_to=_tier_bound(tier["up_to"]),
                unit_price=_decimal(tier["unit_price"], "asset tier unit_price"),
            )
            for tier in item.get("asset_price_tiers", [])
        )
        return Plan(
            plan_id=str(item["plan_id"]),
            name=str(item["name"]),
            limits=limits,
            features=frozenset(features),
            monthly_price=None if price is None else _decimal(price, "monthly_price"),
            currency=str(item.get("currency", "USD")),
            annual_discount_percent=_decimal(item.get("annual_discount_percent", "0"), "annual_discount_percent"),
            asset_price_tiers=tiers,
        )
    except (KeyError, ValueError, TypeError) as exc:
        raise ConfigurationError(f"invalid plan: {type(exc).__name__}: {exc}") from exc


def _subscription(item: dict[str, Any]) -> Subscription:
    unknown = set(item) - _SUB_KEYS
    if unknown:
        raise ConfigurationError(f"unknown subscription field(s): {sorted(unknown)}")
    try:
        return Subscription(
            organization_id=str(item["organization_id"]),
            plan_id=str(item["plan_id"]),
            period_anchor=datetime.fromisoformat(str(item["period_anchor"])),
            status=SubscriptionStatus(item.get("status", "active")),
            interval=BillingInterval(item.get("interval", "monthly")),
            discount_percent=_decimal(item.get("discount_percent", "0"), "discount_percent"),
        )
    except (KeyError, ValueError, TypeError) as exc:
        raise ConfigurationError(f"invalid subscription: {type(exc).__name__}: {exc}") from exc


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
