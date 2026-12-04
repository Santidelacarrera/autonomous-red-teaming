"""LAB FIXTURE: a synthetic organization setup for the development composition and demos.

Nothing here touches real infrastructure. The rules, the asset and its insecure configuration are
invented to show the three outcomes of Controlled Autonomy: an automatic low-risk fix, a fix that
waits for a human, and a finding whose change risk is undetermined and therefore never runs.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from art_sim.mesh.adapter import LabConfigAdapter
from art_sim.mesh.models import Policy, Risk, Rule
from art_sim.mesh.orchestrator import MeshOrchestrator

LAB_ASSET = "lab-1"
# Illustrative, operator-asserted mapping for the synthetic lab rules (verified against the loaded catalog
# at report time; an id the catalog does not contain is reported as unresolved, never accepted).
LAB_ATTACK_MAP = {
    "LAB-PUBLIC": ("T1530",),
    "LAB-TLS": ("T1040",),
    "LAB-MFA": ("T1078",),
}
LAB_RULES = {
    "LAB-PUBLIC": Rule(rule_id="LAB-PUBLIC", key="public_access", secure_value=False,
                       description="Lab bucket must not be publicly readable", severity=Risk.HIGH,
                       change_risk=Risk.LOW),
    "LAB-TLS": Rule(rule_id="LAB-TLS", key="tls_min_version", secure_value="1.2",
                    description="Lab service must require TLS 1.2 or newer", severity=Risk.MEDIUM,
                    change_risk=Risk.MEDIUM),
    "LAB-MFA": Rule(rule_id="LAB-MFA", key="admin_mfa", secure_value=True,
                    description="Lab admin accounts must use MFA", severity=Risk.HIGH, change_risk=None),
}


def lab_orchestrator(organization_id: str) -> MeshOrchestrator:
    """One synthetic asset per organization, valid for 30 days from creation."""
    adapter = LabConfigAdapter(
        organization_id,
        {LAB_ASSET: ("lab", {"public_access": True, "tls_min_version": "1.0", "admin_mfa": False})},
    )
    policy = Policy(
        organization_id=organization_id,
        version="lab-policy-1",
        # Explicit opt-in for this synthetic fixture only; real policies default to Level 2.
        allow_automatic_execution=True,
        expires_at=datetime.now(UTC) + timedelta(days=30),
        allowed_assets=frozenset({LAB_ASSET}),
        allowed_environments=frozenset({"lab"}),
        allowed_keys=frozenset({"public_access", "tls_min_version", "admin_mfa"}),
    )
    return MeshOrchestrator(organization_id, adapter, LAB_RULES, policy)
