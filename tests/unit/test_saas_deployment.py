"""Stripe is opt-in, and only the API receives provider verification credentials."""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest
import yaml  # type: ignore[import-untyped,unused-ignore]

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.skipif(shutil.which("helm") is None, reason="helm is not installed")
def test_chart_requires_billing_and_projects_stripe_secrets_only_into_api() -> None:
    base = ["helm", "template", "saas", str(ROOT / "deploy/helm/art-sim"), "--set", "image.tag=test"]
    defaults = subprocess.run(base, capture_output=True, text=True, check=True).stdout
    assert 'key: "ART_STRIPE_API_KEY"' not in defaults
    refused = subprocess.run([*base, "--set", "config.ART_STRIPE_MODE=test"], capture_output=True, text=True, check=False)
    assert refused.returncode and "billing.enabled is required" in refused.stderr
    enabled = subprocess.run([*base, "--set", "config.ART_STRIPE_MODE=test", "--set", "billing.enabled=true",
                              "--set", "billing.existingConfigMap=billing-fixture"], capture_output=True, text=True, check=True).stdout
    deployments = [doc for doc in yaml.safe_load_all(enabled) if doc and doc.get("kind") == "Deployment"]
    for deployment in deployments:
        pod = deployment["spec"]["template"]["spec"]
        keys = {item["key"] for volume in pod.get("volumes", []) for item in volume.get("secret", {}).get("items", [])}
        api = any(container["name"] == "api" for container in pod["containers"])
        assert ("ART_STRIPE_API_KEY" in keys) is api
        assert ("ART_STRIPE_WEBHOOK_SECRET" in keys) is api
    live = subprocess.run([*base, "--set", "config.ART_STRIPE_MODE=live", "--set", "billing.enabled=true",
                           "--set", "billing.existingConfigMap=billing-fixture"],
                          capture_output=True, text=True, check=False)
    assert live.returncode and "ART_STRIPE_ALLOW_LIVE=true" in live.stderr
