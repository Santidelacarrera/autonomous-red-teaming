"""Multi-factor vulnerability prioritisation with documented, configurable, explainable scores.

Methodology (all scores 0-100, higher = act sooner):

``exploitability = 100 * sum(w_i * f_i) / sum(w_i)`` over the factors that are actually
*available*; a factor with no data is dropped and listed in ``missing_factors`` instead of being
assumed 0 or 1 (so "no EPSS loaded" is never mistaken for "EPSS says safe").

  * cvss       f = CVSS base / 10
  * epss       f = EPSS probability (0-1)                          [needs an EPSS snapshot]
  * kev        f = 1 if listed in CISA KEV else 0                  [needs a KEV snapshot]
  * exploit    f = 1 only when exploit evidence is on record AND the finding is CONFIRMED

``business_impact`` = asset value / max asset value (criticality x crown-jewel multiplier).
``attack_path``    = share of attack-route mass that traverses the asset (Choke Point engine).
``risk = exploitability * (w_impact * business_impact + w_path * attack_path) / 100``.
When no route analysis is available (``path_share is None``) ``attack_path`` is listed in
``missing_factors`` and the risk is renormalized over the remaining weight (impact only).
``remediation_priority`` = risk, divided by ``1 + cost_weight * cost_usd/1000`` ONLY when the
mitigation cost is known; unknown cost leaves the ranking on risk alone and is flagged.

A CVE existing on an asset (DETECTED) never raises the exploit factor: only validation evidence
(CONFIRMED) does. KEV means exploited in the wild globally, not confirmed on this asset.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from decimal import Decimal
from enum import StrEnum
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

from art_sim.domain.models import Asset, Vulnerability
from art_sim.exposure.graph import CRITICALITY_VALUE
from art_sim.intel.feeds import IntelSnapshot

_MAX_ASSET_VALUE = max(CRITICALITY_VALUE.values()) * 2.0


class FindingStatus(StrEnum):
    """How much we actually know about a finding."""

    DETECTED = "detected"  # scanner/inventory match; no proof it is exploitable here
    CONFIRMED = "confirmed"  # validated by BAS / telemetry evidence
    INFERRED = "inferred"  # derived from topology or configuration, no CVE match


@dataclass(frozen=True, slots=True)
class Finding:
    """A vulnerability plus its evidentiary status."""

    vulnerability: Vulnerability
    status: FindingStatus = FindingStatus.DETECTED
    evidence_refs: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.status is FindingStatus.CONFIRMED and not self.evidence_refs:
            raise ValueError("a CONFIRMED finding must reference its validation evidence")


class PrioritizationWeights(BaseModel):
    """Operator-tunable weights (validated; defaults documented in the module docstring)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    cvss: float = Field(default=0.25, ge=0.0, le=1.0)
    epss: float = Field(default=0.25, ge=0.0, le=1.0)
    kev: float = Field(default=0.30, ge=0.0, le=1.0)
    exploit: float = Field(default=0.20, ge=0.0, le=1.0)
    impact: float = Field(default=0.5, ge=0.0, le=1.0)
    path: float = Field(default=0.5, ge=0.0, le=1.0)
    cost_weight: float = Field(default=1.0, ge=0.0, le=10.0)

    @model_validator(mode="after")
    def _balanced(self) -> PrioritizationWeights:
        if abs(self.impact + self.path - 1.0) > 1e-9:
            raise ValueError("impact and path weights must sum to 1")
        if self.cvss + self.epss + self.kev + self.exploit <= 0:
            raise ValueError("at least one exploitability weight must be positive")
        return self


@dataclass(frozen=True, slots=True)
class Factor:
    """One explained contribution."""

    name: str
    value: float
    weight: float
    detail: str


@dataclass(frozen=True, slots=True)
class PrioritizedFinding:
    """Scored finding with every number needed to explain its position."""

    finding: Finding
    asset_name: str
    exploitability: float
    business_impact: float
    attack_path: float
    risk: float
    remediation_priority: float
    cost_usd: Decimal | None
    factors: tuple[Factor, ...]
    missing_factors: tuple[str, ...]
    explanation: str = field(default="")


def prioritize(
    findings: list[Finding],
    assets: Mapping[UUID, Asset],
    *,
    intel: IntelSnapshot | None = None,
    path_share: Mapping[UUID, float] | None = None,
    mitigation_cost_usd: Mapping[UUID, Decimal | None] | None = None,
    weights: PrioritizationWeights | None = None,
) -> list[PrioritizedFinding]:
    """Rank findings by risk; ties broken by CVE id then title for determinism."""
    w = weights or PrioritizationWeights()
    shares = path_share or {}
    costs = mitigation_cost_usd or {}
    scored: list[PrioritizedFinding] = []
    for finding in findings:
        vuln = finding.vulnerability
        asset = assets.get(vuln.affected_asset_id)
        if asset is None:
            raise ValueError(f"finding references unknown asset {vuln.affected_asset_id}")
        factors, missing = _exploit_factors(finding, intel, w)
        weight_sum = sum(f.weight for f in factors)
        exploitability = 100.0 * sum(f.weight * f.value for f in factors) / weight_sum if weight_sum else 0.0
        value = CRITICALITY_VALUE[asset.criticality] * (2.0 if asset.is_crown_jewel else 1.0)
        impact = 100.0 * value / _MAX_ASSET_VALUE
        path = 100.0 * min(1.0, max(0.0, shares.get(asset.asset_id, 0.0)))
        if path_share is None:  # no route analysis at all: drop the factor and renormalize, never score it as 0
            risk = exploitability * impact / 100.0
            missing = (*missing, "attack_path")
        else:
            risk = exploitability * (w.impact * impact + w.path * path) / 100.0
        cost = costs.get(asset.asset_id)
        priority = risk if cost is None else risk / (1.0 + w.cost_weight * float(cost) / 1000.0)
        if cost is None:
            missing = (*missing, "mitigation_cost")
        scored.append(
            PrioritizedFinding(
                finding=finding,
                asset_name=asset.name,
                exploitability=round(exploitability, 2),
                business_impact=round(impact, 2),
                attack_path=round(path, 2),
                risk=round(risk, 2),
                remediation_priority=round(priority, 2),
                cost_usd=cost,
                factors=factors,
                missing_factors=missing,
                explanation=_explain(finding, asset, exploitability, impact, path, risk, factors, missing),
            )
        )
    scored.sort(key=lambda p: (-p.remediation_priority, p.finding.vulnerability.cve_id or "", p.finding.vulnerability.title))
    return scored


def _exploit_factors(
    finding: Finding, intel: IntelSnapshot | None, w: PrioritizationWeights
) -> tuple[tuple[Factor, ...], tuple[str, ...]]:
    vuln = finding.vulnerability
    factors = [Factor("cvss", vuln.cvss_score / 10.0, w.cvss, f"CVSS base {vuln.cvss_score}")]
    missing: list[str] = []
    cve = vuln.cve_id
    if intel is not None and intel.epss_scored is not None and cve is not None:
        entry = intel.epss.get(cve)
        if entry is None:
            missing.append("epss")
        else:
            factors.append(Factor("epss", entry.score, w.epss, f"EPSS {entry.score:.3f} (p{entry.percentile:.0%})"))
    else:
        missing.append("epss")
    if intel is not None and intel.kev_released is not None and cve is not None:
        listed = cve in intel.kev
        factors.append(Factor("kev", 1.0 if listed else 0.0, w.kev, "listed in CISA KEV" if listed else "not in CISA KEV"))
    else:
        missing.append("kev")
    confirmed_exploit = finding.status is FindingStatus.CONFIRMED and vuln.is_exploit_available
    factors.append(
        Factor(
            "exploit",
            1.0 if confirmed_exploit else 0.0,
            w.exploit,
            "exploit validated on this asset" if confirmed_exploit else f"no validated exploit ({finding.status.value})",
        )
    )
    return tuple(f for f in factors if f.weight > 0), tuple(missing)


def _explain(
    finding: Finding,
    asset: Asset,
    exploitability: float,
    impact: float,
    path: float,
    risk: float,
    factors: tuple[Factor, ...],
    missing: tuple[str, ...],
) -> str:
    drivers = "; ".join(f"{f.name}: {f.detail}" for f in factors)
    text = (
        f"{finding.vulnerability.cve_id or finding.vulnerability.title} on {asset.name} "
        f"[{finding.status.value}] risk {risk:.1f} = exploitability {exploitability:.1f} x "
        f"(impact {impact:.1f} / attack-path {path:.1f}). Exploitability drivers - {drivers}."
    )
    if missing:
        text += f" Not available (excluded, not assumed): {', '.join(missing)}."
    return text
