"""HYPOTHETICAL launch plans, for tests, demos and as a template. Never loaded by default.

These numbers are a *hypothesis* derived from the market research in docs/pricing-benchmark.md
(low-confidence third-party figures), not a decision. The operator must validate them with real
prospects and their own cost to serve before using them. Nothing in the production composition
references this module.
"""

from __future__ import annotations

from decimal import Decimal

from art_sim.billing.models import AssetPriceTier, Metric, Plan

STARTER = Plan(
    "starter",
    "Starter (hypothetical)",
    {Metric.SIMULATION_RUN: 20, Metric.EXPOSURE_ANALYSIS: 20, Metric.ASSETS_MONITORED: 50},
    frozenset(),
    monthly_price=Decimal(299),
    annual_discount_percent=Decimal(20),
)

TEAM = Plan(
    "team",
    "Team (hypothetical)",
    {Metric.SIMULATION_RUN: 100, Metric.EXPOSURE_ANALYSIS: 100, Metric.ASSETS_MONITORED: 250},
    frozenset({"choke_points", "compliance_report"}),
    monthly_price=Decimal(499),
    annual_discount_percent=Decimal(20),
)

# Volume pricing per asset per year, inside the $20-$30 band seen for Rapid7 Exposure Command.
ENTERPRISE = Plan(
    "enterprise",
    "Enterprise (hypothetical, quote-based)",
    {Metric.SIMULATION_RUN: None, Metric.EXPOSURE_ANALYSIS: None, Metric.ASSETS_MONITORED: None},
    frozenset({"choke_points", "compliance_report", "oidc_sso", "audit_forwarding"}),
    asset_price_tiers=(
        AssetPriceTier(500, Decimal(30)),
        AssetPriceTier(1500, Decimal(25)),
        AssetPriceTier(None, Decimal(20)),
    ),
)

HYPOTHETICAL_PLANS: tuple[Plan, ...] = (STARTER, TEAM, ENTERPRISE)
