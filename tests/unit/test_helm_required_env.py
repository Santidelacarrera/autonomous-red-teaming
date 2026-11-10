"""The deployment manifests must set every variable the production composition requires.

A missing variable makes the API refuse to start (ConfigurationError), so the pod would crash-loop.
`helm lint` and `helm template` cannot catch that: they only check that the chart renders. This
test compares the variables the application requires with what the chart and compose file set.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml  # type: ignore[import-untyped, unused-ignore]

REPO = Path(__file__).resolve().parents[2]


def _required_variables() -> set[str]:
    required: set[str] = set()
    for relative in ("src/art_sim/platform/production_config.py", "src/art_sim/api/compose.py"):
        text = (REPO / relative).read_text(encoding="utf-8")
        required |= set(re.findall(r'_required(?:_int|_env)?\(\s*"(ART_[A-Z0-9_]+)"', text))
    # Enforced as "must be true" by ProductionDependencySettings even though it has a default.
    required.add("ART_TLS_TERMINATED_UPSTREAM")
    return required


def test_the_scan_actually_finds_the_required_variables() -> None:
    required = _required_variables()
    assert len(required) >= 18  # guards against the regular expressions silently matching nothing
    assert {"ART_TRUSTED_PROXY_HOPS", "ART_BROKER_ENDPOINT", "ART_AUDIT_RETENTION_DAYS"} <= required


def test_helm_chart_sets_every_required_variable() -> None:
    values = yaml.safe_load((REPO / "deploy/helm/art-sim/values.yaml").read_text(encoding="utf-8"))
    deployment = (REPO / "deploy/helm/art-sim/templates/deployment.yaml").read_text(encoding="utf-8")
    provided = set(values["config"]) | set(re.findall(r"- name: (ART_[A-Z0-9_]+)", deployment))
    assert sorted(_required_variables() - provided) == []


def test_compose_production_stack_sets_every_required_variable() -> None:
    compose = yaml.safe_load((REPO / "docker-compose.prod.yml").read_text(encoding="utf-8"))
    provided = set(compose["services"]["api"]["environment"])
    assert sorted(_required_variables() - provided) == []


def test_chart_defaults_keep_the_security_posture() -> None:
    config = yaml.safe_load((REPO / "deploy/helm/art-sim/values.yaml").read_text(encoding="utf-8"))["config"]
    assert config["ART_ENV"] == "production" and config["ART_AUTH_MODE"] == "oidc"
    assert config["ART_TLS_TERMINATED_UPSTREAM"] == "true"
    assert int(config["ART_TRUSTED_PROXY_HOPS"]) >= 1
    assert config["ART_RATE_LIMIT_ENABLED"] == "true" and config["ART_HSTS_ENABLED"] == "true"
    assert config["ART_RATE_LIMIT_ENDPOINT"].startswith("rediss://")  # TLS to Redis by default
    assert config["ART_BROKER_ENDPOINT"].startswith("rediss://")


@pytest.mark.parametrize("name", ["ART_AUDIT_RETENTION_DAYS", "ART_SIMULATION_RETENTION_DAYS"])
def test_retention_windows_are_positive_integers(name: str) -> None:
    config = yaml.safe_load((REPO / "deploy/helm/art-sim/values.yaml").read_text(encoding="utf-8"))["config"]
    assert int(config[name]) > 0
