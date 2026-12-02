"""Job pods must not match the API selector (PDB/HPA/Service) and retention must keep an audit sink."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml  # type: ignore[import-untyped, unused-ignore]

CHART = Path(__file__).resolve().parents[2] / "deploy/helm/art-sim"
pytestmark = pytest.mark.skipif(shutil.which("helm") is None, reason="helm is not installed")


@pytest.fixture(scope="module")
def docs() -> list[dict[str, Any]]:
    out = subprocess.run(
        ["helm", "template", "rel", str(CHART), "--set", "image.tag=test", "--set", "retention.enabled=true",
         "--set", "intel.enabled=true", "--set", "intel.attack.enabled=true",
         "--set", "intel.existingClaim=intel", "--set", "billing.enabled=false"],
        check=True, capture_output=True, text=True,
    ).stdout
    return [d for d in yaml.safe_load_all(out) if d]


def _by_kind(docs: list[dict[str, Any]], kind: str) -> list[dict[str, Any]]:
    return [d for d in docs if d["kind"] == kind]


def _job_pod_templates(docs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    cron = [c["spec"]["jobTemplate"]["spec"]["template"] for c in _by_kind(docs, "CronJob")]
    return cron + [j["spec"]["template"] for j in _by_kind(docs, "Job")]


def test_job_pods_do_not_match_the_api_selector_or_pdb(docs: list[dict[str, Any]]) -> None:
    selector = _by_kind(docs, "Deployment")[0]["spec"]["selector"]["matchLabels"]
    assert _by_kind(docs, "PodDisruptionBudget")[0]["spec"]["selector"]["matchLabels"] == selector
    templates = _job_pod_templates(docs)
    assert len(templates) == 4  # attack, intel, retention, migration
    for template in templates:
        labels = template["metadata"]["labels"]
        assert not selector.items() <= labels.items(), labels


def test_job_pods_stay_under_a_network_policy(docs: list[dict[str, Any]]) -> None:
    policies = {p["metadata"]["name"]: p["spec"] for p in _by_kind(docs, "NetworkPolicy")}
    job_policy = policies["rel-art-sim-jobs"]
    for template in _job_pod_templates(docs):
        assert job_policy["podSelector"]["matchLabels"].items() <= template["metadata"]["labels"].items()
    api_labels = _by_kind(docs, "Deployment")[0]["spec"]["template"]["metadata"]["labels"]
    assert not job_policy["podSelector"]["matchLabels"].items() <= api_labels.items()
    assert "ingress" not in job_policy


def test_retention_job_writes_to_the_audit_volume(docs: list[dict[str, Any]]) -> None:
    cron = next(c for c in _by_kind(docs, "CronJob") if c["metadata"]["name"].endswith("-retention"))
    pod = cron["spec"]["jobTemplate"]["spec"]["template"]["spec"]
    container = pod["containers"][0]
    env = {e["name"]: e for e in container["env"]}
    assert env["ART_AUDIT_PATH"]["value"] == "/app/var/audit/retention-$(POD_NAME).jsonl"
    assert env["POD_NAME"]["valueFrom"]["fieldRef"]["fieldPath"] == "metadata.name"
    assert {"name": "audit", "mountPath": "/app/var/audit"} in container["volumeMounts"]
    volume = next(v for v in pod["volumes"] if v["name"] == "audit")
    assert volume["persistentVolumeClaim"]["claimName"] == "rel-art-sim-audit"
