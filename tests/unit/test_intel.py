"""Feeds, prioritisation and ATT&CK coverage: behaviour that must hold for honest reporting."""

from __future__ import annotations

import json
from datetime import date
from decimal import Decimal

import pytest

from art_sim.domain.models import Asset, AssetType, Criticality, Environment, Vulnerability
from art_sim.intel import (
    ControlOutcome,
    CoverageStatus,
    Evaluation,
    FeedError,
    Finding,
    FindingStatus,
    PrioritizationWeights,
    build_matrix,
    build_snapshot,
    parse_epss_csv,
    parse_kev,
    prioritize,
    summarize,
)

KEV_DOC = json.dumps(
    {
        "title": "CISA KEV",
        "dateReleased": "2026-11-01T10:00:00.000Z",
        "vulnerabilities": [
            {
                "cveID": "CVE-2024-0001",
                "dateAdded": "2026-10-01",
                "dueDate": "2026-10-22",
                "knownRansomwareCampaignUse": "Known",
            }
        ],
    }
)
EPSS_CSV = (
    "#model_version:v2025.03.14,score_date:2026-11-05T00:00:00+0000\n"
    "cve,epss,percentile\nCVE-2024-0001,0.90,0.99\nCVE-2024-0002,0.01,0.20\n"
)


def _asset(name: str, criticality: Criticality, *, crown: bool = False) -> Asset:
    return Asset(
        name=name,
        asset_type=AssetType.DATABASE if crown else AssetType.COMPUTE,
        environment=Environment.SHADOW,
        criticality=criticality,
        is_crown_jewel=crown,
        provider="aws",
    )


def _vuln(asset: Asset, cve: str, cvss: float, *, exploit: bool = False) -> Vulnerability:
    return Vulnerability(
        cve_id=cve,
        title=f"issue {cve}",
        severity=Criticality.HIGH,
        cvss_score=cvss,
        affected_asset_id=asset.asset_id,
        exploit_available=exploit,
    )


# ----------------------------------------------------------------------------------- feeds
def test_parse_kev_and_epss() -> None:
    kev, released = parse_kev(KEV_DOC)
    assert released == date(2026, 11, 1)
    assert kev["CVE-2024-0001"].ransomware_use and kev["CVE-2024-0001"].due_date == date(2026, 10, 22)
    epss, scored = parse_epss_csv(EPSS_CSV)
    assert scored == date(2026, 11, 5) and epss["CVE-2024-0001"].score == 0.90
    snap = build_snapshot(kev_raw=KEV_DOC, epss_raw=EPSS_CSV)
    assert snap.age_days(date(2026, 11, 8)) == {"kev": 7, "epss": 3}


@pytest.mark.parametrize(
    "raw",
    [
        "not json",
        json.dumps({"vulnerabilities": "nope"}),
        json.dumps({"vulnerabilities": [{"cveID": "CVE-bad", "dateAdded": "2026-01-01"}]}),
        json.dumps({"vulnerabilities": [{"cveID": "CVE-2024-0001", "dateAdded": "yesterday"}]}),
    ],
)
def test_kev_rejects_malformed_input(raw: str) -> None:
    with pytest.raises(FeedError):
        parse_kev(raw)


@pytest.mark.parametrize(
    "raw",
    ["cve,score\nCVE-2024-0001,0.1\n", "cve,epss,percentile\nCVE-2024-0001,1.5,0.1\n",
     "cve,epss,percentile\nNOT-A-CVE,0.1,0.1\n", "cve,epss,percentile\nCVE-2024-0001,abc,0.1\n"],
)
def test_epss_rejects_malformed_input(raw: str) -> None:
    with pytest.raises(FeedError):
        parse_epss_csv(raw)


def test_missing_feed_stays_missing() -> None:
    snap = build_snapshot(kev_raw=KEV_DOC)
    assert snap.epss == {} and snap.epss_scored is None and snap.age_days()["epss"] is None


# ----------------------------------------------------------------------------- prioritisation
def test_priority_is_not_cvss_order() -> None:
    db = _asset("central-db", Criticality.CRITICAL, crown=True)
    web = _asset("web", Criticality.LOW)
    high_cvss_low_value = Finding(_vuln(web, "CVE-2024-0002", 9.8))
    kev_on_crown = Finding(_vuln(db, "CVE-2024-0001", 7.5))
    snap = build_snapshot(kev_raw=KEV_DOC, epss_raw=EPSS_CSV)
    ranked = prioritize(
        [high_cvss_low_value, kev_on_crown],
        {db.asset_id: db, web.asset_id: web},
        intel=snap,
        path_share={db.asset_id: 0.8, web.asset_id: 0.0},
    )
    assert ranked[0].finding is kev_on_crown
    assert ranked[0].risk > ranked[1].risk
    assert "listed in CISA KEV" in ranked[0].explanation


def test_missing_intel_is_excluded_not_assumed() -> None:
    a = _asset("svc", Criticality.HIGH)
    result = prioritize([Finding(_vuln(a, "CVE-2024-0001", 8.0))], {a.asset_id: a})[0]
    assert set(result.missing_factors) == {"epss", "kev", "attack_path", "mitigation_cost"}
    assert {f.name for f in result.factors} == {"cvss", "exploit"}
    assert "Not available" in result.explanation


def test_missing_attack_path_is_excluded_and_renormalized_not_scored_zero() -> None:
    a = _asset("svc", Criticality.HIGH)
    finding = Finding(_vuln(a, "CVE-2024-0001", 8.0))
    unknown = prioritize([finding], {a.asset_id: a})[0]
    zero = prioritize([finding], {a.asset_id: a}, path_share={})[0]  # analysed: this asset carries no route mass
    assert "attack_path" in unknown.missing_factors and "attack_path" not in zero.missing_factors
    assert unknown.risk == round(unknown.exploitability * unknown.business_impact / 100.0, 2)
    assert unknown.risk > zero.risk  # not halved by a factor that was never measured


def test_detected_cve_does_not_count_as_exploitable_until_confirmed() -> None:
    a = _asset("svc", Criticality.HIGH)
    assets = {a.asset_id: a}
    vuln = _vuln(a, "CVE-2024-0003", 8.0, exploit=True)
    detected = prioritize([Finding(vuln)], assets, path_share={a.asset_id: 1.0})[0]
    confirmed = prioritize(
        [Finding(vuln, FindingStatus.CONFIRMED, ("run-42",))], assets, path_share={a.asset_id: 1.0}
    )[0]
    assert confirmed.exploitability > detected.exploitability
    with pytest.raises(ValueError, match="evidence"):
        Finding(vuln, FindingStatus.CONFIRMED)


def test_known_cost_lowers_priority_but_unknown_cost_does_not_zero_it() -> None:
    a = _asset("svc", Criticality.HIGH)
    assets = {a.asset_id: a}
    finding = Finding(_vuln(a, "CVE-2024-0003", 8.0))
    free = prioritize([finding], assets, mitigation_cost_usd={a.asset_id: Decimal(0)})[0]
    costly = prioritize([finding], assets, mitigation_cost_usd={a.asset_id: Decimal(5000)})[0]
    unknown = prioritize([finding], assets)[0]
    assert free.remediation_priority == free.risk > costly.remediation_priority
    assert unknown.remediation_priority == unknown.risk


def test_weights_are_validated_and_configurable() -> None:
    with pytest.raises(ValueError, match="sum to 1"):
        PrioritizationWeights(impact=0.9, path=0.9)
    a = _asset("svc", Criticality.HIGH)
    finding = Finding(_vuln(a, "CVE-2024-0001", 5.0))
    snap = build_snapshot(kev_raw=KEV_DOC, epss_raw=EPSS_CSV)
    base = prioritize([finding], {a.asset_id: a}, intel=snap)[0]
    kev_heavy = prioritize(
        [finding], {a.asset_id: a}, intel=snap, weights=PrioritizationWeights(kev=1.0, cvss=0.01)
    )[0]
    assert kev_heavy.exploitability > base.exploitability


def test_unknown_asset_is_rejected() -> None:
    ghost = _asset("ghost", Criticality.LOW)
    with pytest.raises(ValueError, match="unknown asset"):
        prioritize([Finding(_vuln(ghost, "CVE-2024-0009", 5.0))], {})


# ---------------------------------------------------------------------------------- coverage
def test_coverage_requires_evidence_and_keeps_gaps_visible() -> None:
    evals = [
        Evaluation("T1021", "lateral_movement", "edr", ControlOutcome.DETECTED, "run-1"),
        Evaluation("T1078", "privilege_escalation", "iam-guard", ControlOutcome.PREVENTED, "run-2"),
        Evaluation("T1552", "credential_access", "edr", ControlOutcome.NOT_DETECTED, "run-3"),
    ]
    matrix = build_matrix(evals, in_scope_techniques=("T1021", "T1078", "T1552", "T1611"))
    assert matrix["T1021"].status is CoverageStatus.DETECTED
    assert matrix["T1078"].status is CoverageStatus.PREVENTED
    assert matrix["T1552"].status is CoverageStatus.GAP and matrix["T1552"].controls_missing == ("edr",)
    assert matrix["T1611"].status is CoverageStatus.NOT_EVALUATED  # integration alone is not coverage
    assert summarize(matrix) == {"not_evaluated": 1, "gap": 1, "detected": 1, "prevented": 1, "inconsistent": 0}


def test_conflicting_outcomes_are_flagged() -> None:
    evals = [
        Evaluation("T1021.001", "lateral_movement", "edr", ControlOutcome.DETECTED, "run-1"),
        Evaluation("T1021.001", "lateral_movement", "edr", ControlOutcome.NOT_DETECTED, "run-2"),
    ]
    assert build_matrix(evals)["T1021.001"].status is CoverageStatus.INCONSISTENT


def test_evaluation_validates_inputs() -> None:
    with pytest.raises(ValueError, match="technique"):
        Evaluation("X1", "discovery", "edr", ControlOutcome.DETECTED, "r")
    with pytest.raises(ValueError, match="evidence"):
        Evaluation("T1021", "discovery", "edr", ControlOutcome.DETECTED, "  ")
