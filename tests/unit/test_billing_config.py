"""Operator billing files are bounded and strictly validated; nothing is coerced or defaulted."""

from __future__ import annotations

import json
from decimal import Decimal
from pathlib import Path

import pytest

from art_sim.billing import (
    BillingInterval,
    Metric,
    SubscriptionStatus,
    billing_files_from_environment,
    load_plans,
    load_subscriptions,
)
from art_sim.billing.config import MAX_FILE_BYTES
from art_sim.domain.exceptions import ConfigurationError

PLAN = {
    "plan_id": "team",
    "name": "Team",
    "limits": {"simulation_run": 100, "exposure_analysis": None, "assets_monitored": 500},
    "features": ["choke_points"],
    "monthly_price": "199.00",
}
SUB = {"organization_id": "acme", "plan_id": "team", "period_anchor": "2026-11-01T00:00:00+00:00"}


def _write(path: Path, document: object) -> Path:
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def test_valid_files_load_exactly_as_written(tmp_path: Path) -> None:
    plans = load_plans(_write(tmp_path / "plans.json", {"plans": [PLAN]}))
    assert plans[0].limits == {Metric.SIMULATION_RUN: 100, Metric.EXPOSURE_ANALYSIS: None, Metric.ASSETS_MONITORED: 500}
    assert plans[0].monthly_price == Decimal("199.00") and plans[0].features == {"choke_points"}
    subs = load_subscriptions(
        _write(tmp_path / "subs.json", {"subscriptions": [SUB | {"status": "suspended", "interval": "annual", "discount_percent": "10"}]}),
        plans,
    )
    assert subs[0].status is SubscriptionStatus.SUSPENDED and subs[0].interval is BillingInterval.ANNUAL
    assert subs[0].discount_percent == Decimal(10)


def test_a_plan_without_a_price_stays_unpriced(tmp_path: Path) -> None:
    free = {k: v for k, v in PLAN.items() if k != "monthly_price"}
    assert load_plans(_write(tmp_path / "p.json", {"plans": [free]}))[0].monthly_price is None


def test_per_asset_tiers_are_validated(tmp_path: Path) -> None:
    tiered = {k: v for k, v in PLAN.items() if k != "monthly_price"} | {
        "asset_price_tiers": [{"up_to": 100, "unit_price": "10"}, {"up_to": None, "unit_price": "8"}]
    }
    assert len(load_plans(_write(tmp_path / "p.json", {"plans": [tiered]}))[0].asset_price_tiers) == 2
    bad = tiered | {"asset_price_tiers": [{"up_to": None, "unit_price": "8"}, {"up_to": 100, "unit_price": "10"}]}
    with pytest.raises(ConfigurationError):
        load_plans(_write(tmp_path / "p2.json", {"plans": [bad]}))


@pytest.mark.parametrize("bound", [99.9, 100.0, True, "500", [1]])
def test_tier_bound_is_never_coerced(tmp_path: Path, bound: object) -> None:
    plan = {k: v for k, v in PLAN.items() if k != "monthly_price"} | {
        "asset_price_tiers": [{"up_to": bound, "unit_price": "10"}, {"up_to": None, "unit_price": "8"}]
    }
    with pytest.raises(ConfigurationError):
        load_plans(_write(tmp_path / "p.json", {"plans": [plan]}))


@pytest.mark.parametrize(
    "mutation",
    [
        {"monthly_price": 199.0},  # a JSON number: floats never carry money
        {"monthly_price": "not-a-number"},
        {"monthly_price": "NaN"},
        {"monthly_price": "-1"},
        {"limits": {"made_up_metric": 5}},
        {"limits": {"simulation_run": 1.5}},
        {"limits": {"simulation_run": True}},
        {"limits": {"simulation_run": -1}},
        {"limits": "many"},
        {"features": "choke_points"},
        {"surprise": 1},
        {"annual_discount_percent": "101"},
    ],
)
def test_malformed_plans_are_rejected_not_coerced(tmp_path: Path, mutation: dict[str, object]) -> None:
    with pytest.raises(ConfigurationError):
        load_plans(_write(tmp_path / "p.json", {"plans": [PLAN | mutation]}))


@pytest.mark.parametrize(
    "mutation",
    [
        {"plan_id": "ghost"},
        {"period_anchor": "2026-11-01T00:00:00"},  # naive timestamp
        {"period_anchor": "2026-11-30T00:00:00+00:00"},  # day above 28
        {"period_anchor": "yesterday"},
        {"status": "free-forever"},
        {"discount_percent": "150"},
        {"surprise": True},
    ],
)
def test_malformed_subscriptions_are_rejected(tmp_path: Path, mutation: dict[str, object]) -> None:
    plans = load_plans(_write(tmp_path / "p.json", {"plans": [PLAN]}))
    with pytest.raises(ConfigurationError):
        load_subscriptions(_write(tmp_path / "s.json", {"subscriptions": [SUB | mutation]}), plans)


def test_structure_bounds_and_duplicates_are_enforced(tmp_path: Path) -> None:
    documents: list[object] = [{}, {"plans": []}, {"plans": "x"}, {"plans": [PLAN], "extra": 1}, [1, 2]]
    for document in documents:
        with pytest.raises(ConfigurationError):
            load_plans(_write(tmp_path / "p.json", document))
    with pytest.raises(ConfigurationError, match="duplicate plan_id"):
        load_plans(_write(tmp_path / "p.json", {"plans": [PLAN, PLAN]}))
    plans = load_plans(_write(tmp_path / "p.json", {"plans": [PLAN]}))
    with pytest.raises(ConfigurationError, match="duplicate organization_id"):
        load_subscriptions(_write(tmp_path / "s.json", {"subscriptions": [SUB, SUB]}), plans)
    (tmp_path / "big.json").write_bytes(b" " * (MAX_FILE_BYTES + 1))
    with pytest.raises(ConfigurationError, match="exceeds"):
        load_plans(tmp_path / "big.json")
    (tmp_path / "bad.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(ConfigurationError, match="not valid JSON"):
        load_plans(tmp_path / "bad.json")
    with pytest.raises(ConfigurationError, match="not readable"):
        load_plans(tmp_path / "absent.json")


def test_environment_requires_both_files_or_neither(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ART_BILLING_PLANS_PATH", raising=False)
    monkeypatch.delenv("ART_BILLING_SUBSCRIPTIONS_PATH", raising=False)
    assert billing_files_from_environment() is None  # billing stays off, as before
    plans = _write(tmp_path / "p.json", {"plans": [PLAN]})
    monkeypatch.setenv("ART_BILLING_PLANS_PATH", str(plans))
    with pytest.raises(ConfigurationError, match="together"):
        billing_files_from_environment()
    monkeypatch.setenv("ART_BILLING_SUBSCRIPTIONS_PATH", str(_write(tmp_path / "s.json", {"subscriptions": [SUB]})))
    loaded = billing_files_from_environment()
    assert loaded is not None and loaded[0][0].plan_id == "team" and loaded[1][0].organization_id == "acme"


@pytest.mark.parametrize("field,value", [("plan_id", 42), ("name", None), ("currency", ["USD"]), ("name", "   ")])
def test_plan_identity_and_currency_fields_are_not_coerced(tmp_path: Path, field: str, value: object) -> None:
    with pytest.raises(ConfigurationError):
        load_plans(_write(tmp_path / "p.json", {"plans": [PLAN | {field: value}]}))


@pytest.mark.parametrize("field,value", [("organization_id", 42), ("organization_id", ""), ("plan_id", True), ("period_anchor", 20261101)])
def test_subscription_identity_fields_are_not_coerced(tmp_path: Path, field: str, value: object) -> None:
    plans = load_plans(_write(tmp_path / "p.json", {"plans": [PLAN]}))
    with pytest.raises(ConfigurationError):
        load_subscriptions(_write(tmp_path / "s.json", {"subscriptions": [SUB | {field: value}]}), plans)


@pytest.mark.parametrize("raw", [
    '{"plans":[{"plan_id":"team","name":"Team","limits":{"simulation_run":1,"simulation_run":null}}]}',
    '{"plans":[{"plan_id":"team","name":"Team","limits":{},"monthly_price":"199","monthly_price":"0"}]}',
    '{"plans":[{"plan_id":"team","name":NaN,"limits":{}}]}',
    '{"plans":[{"plan_id":"team","name":Infinity,"limits":{}}]}',
    '{"plans":' + '[' * 20000 + '0' + ']' * 20000 + '}',
], ids=["duplicate-limit", "duplicate-price", "nan", "infinity", "excessive-depth"])
def test_ambiguous_nonstandard_and_deep_json_fail_with_safe_configuration_error(tmp_path: Path, raw: str) -> None:
    path = tmp_path / "p.json"
    path.write_text(raw, encoding="utf-8")
    with pytest.raises(ConfigurationError, match="not valid JSON"):
        load_plans(path)


def test_subscription_duplicate_identity_cannot_silently_change_tenant(tmp_path: Path) -> None:
    plans = load_plans(_write(tmp_path / "p.json", {"plans": [PLAN]}))
    path = tmp_path / "s.json"
    path.write_text('{"subscriptions":[{"organization_id":"first","organization_id":"second",'
                    '"plan_id":"team","period_anchor":"2026-11-01T00:00:00+00:00"}]}', encoding="utf-8")
    with pytest.raises(ConfigurationError, match="not valid JSON"):
        load_subscriptions(path, plans)


@pytest.mark.parametrize("tiers", [[{"up_to": None, "unit_price": "8", "discount": "50"}], {}, ""])
def test_tier_configuration_has_an_explicit_list_and_exact_fields(tmp_path: Path, tiers: object) -> None:
    plan = {k: v for k, v in PLAN.items() if k != "monthly_price"} | {"asset_price_tiers": tiers}
    with pytest.raises(ConfigurationError):
        load_plans(_write(tmp_path / "p.json", {"plans": [plan]}))


def test_invalid_enum_and_unknown_fields_do_not_echo_supplied_configuration_values(tmp_path: Path) -> None:
    marker = "CONFIDENTIAL-DO-NOT-PRINT"
    for mutation in ({"limits": {marker: 5}}, {marker: "private-value"}):
        with pytest.raises(ConfigurationError) as error:
            load_plans(_write(tmp_path / "p.json", {"plans": [PLAN | mutation]}))
        assert marker not in str(error.value)
    plans = load_plans(_write(tmp_path / "p.json", {"plans": [PLAN]}))
    with pytest.raises(ConfigurationError) as error:
        load_subscriptions(_write(tmp_path / "s.json", {"subscriptions": [SUB | {"status": marker}]}), plans)
    assert marker not in str(error.value)
