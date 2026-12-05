"""Console delivery (same-origin with the API), CI publish gating and the compose overlays.

Static checks run everywhere; the chart renders are skipped when `helm` is not installed.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml  # type: ignore[import-untyped, unused-ignore]

REPO = Path(__file__).resolve().parents[2]
CHART = REPO / "deploy/helm/art-sim"
VITE_ARGS = ("VITE_OIDC_ISSUER", "VITE_OIDC_CLIENT_ID", "VITE_OIDC_SCOPE", "VITE_OIDC_REDIRECT_URI", "VITE_OIDC_STEP_UP_ACR")
needs_helm = pytest.mark.skipif(shutil.which("helm") is None, reason="helm is not installed")


def _text(relative: str) -> str:
    return (REPO / relative).read_text(encoding="utf-8")


def _yaml(relative: str) -> Any:
    return yaml.safe_load(_text(relative))


def test_console_dockerfile_pins_its_bases_and_takes_the_oidc_build_args() -> None:
    dockerfile = _text("Dockerfile.console")
    bases = re.findall(r"^FROM (\S+)", dockerfile, flags=re.MULTILINE)
    assert len(bases) == 3  # frontend build, locked Caddy build, runtime
    assert all(re.fullmatch(r"[\w./-]+:\d+(\.\d+)+[\w.-]*@sha256:[0-9a-f]{64}", base) for base in bases), bases
    assert "npm ci" in dockerfile and "npm run build" in dockerfile
    for name in VITE_ARGS:
        assert f"ARG {name}" in dockerfile
    assert "/etc/caddy/Caddyfile.static" in dockerfile and "/srv" in dockerfile
    assert "GOTOOLCHAIN=local" in dockerfile and "GOFLAGS=-mod=readonly" in dockerfile
    assert "GOPROXY=off go build" in dockerfile and "go mod verify" in dockerfile
    assert "COPY --from=caddy-build /out/caddy /usr/bin/caddy" in dockerfile
    locked = _text("deploy/console/go.mod")
    checksums = _text("deploy/console/go.sum")
    for dependency in ("github.com/klauspost/compress v1.20.2", "golang.org/x/net v0.62.0"):
        assert dependency in locked and f"{dependency} h1:" in checksums


def test_api_image_still_excludes_the_frontend_but_the_console_build_includes_it() -> None:
    assert "frontend" in _text(".dockerignore").split()
    console_ignore = _text("Dockerfile.console.dockerignore").split()
    assert "*" in console_ignore and "!frontend" in console_ignore
    assert "frontend/node_modules" in console_ignore  # never ship the host's modules into the build
    assert "COPY frontend" not in _text("Dockerfile")


@pytest.mark.parametrize("name", ["Caddyfile", "Caddyfile.static"])
def test_edge_serves_the_console_and_keeps_security_headers_and_the_readiness_404(name: str) -> None:
    caddyfile = _text(f"deploy/edge/{name}")
    assert re.search(r"handle /readiness \{\s*respond 404\s*\}", caddyfile)
    assert "root * /srv" in caddyfile and "file_server" in caddyfile
    assert "try_files {path} /index.html" in caddyfile
    for header in ("Strict-Transport-Security", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy"):
        assert header in caddyfile
    # A missing hashed bundle must be a 404, never the SPA page cached as immutable JavaScript.
    assert re.search(r"handle /assets/\* \{[^}]*file_server", caddyfile) and "try_files" not in caddyfile.split("handle {")[0]


def test_compose_edge_proxies_the_api_paths_and_the_static_server_does_not() -> None:
    edge = _text("deploy/edge/Caddyfile")
    assert re.search(r"handle /api/\* \{\s*reverse_proxy api:8080", edge)
    assert re.search(r"handle /health \{\s*reverse_proxy api:8080", edge)
    assert "reverse_proxy" not in _text("deploy/edge/Caddyfile.static")  # the Ingress routes /api and /health


def test_compose_edge_overlay_builds_the_console_with_the_oidc_build_args() -> None:
    edge = _yaml("deploy/edge/docker-compose.edge.yml")["services"]["edge"]
    assert edge["build"]["dockerfile"] == "Dockerfile.console"
    assert set(VITE_ARGS) <= set(edge["build"]["args"])
    assert edge["read_only"] is True and "no-new-privileges:true" in edge["security_opt"]
    assert edge["depends_on"]["api"]["condition"] == "service_started"


def test_ci_container_job_is_gated_and_only_publishes_from_main_or_tags() -> None:
    jobs = _yaml(".github/workflows/ci.yml")["jobs"]
    container = jobs["container"]
    assert {"validate", "unit-py313", "secret-scan"} <= set(container["needs"])
    steps = {step["name"]: step for step in container["steps"] if "name" in step}
    for name in ("Log in to GHCR", "Push the scanned image by digest"):
        condition = steps[name]["if"]
        assert "refs/heads/main" in condition and "refs/tags/" in condition
    for job in ("attest-container", "verify-container-provenance"):
        assert "refs/heads/main" in jobs[job]["if"]
    smoke = next(step["run"] for step in container["steps"] if "smoke" in step.get("name", "").lower() and "import" in step["name"].lower())
    assert "art_sim.api.serve" in smoke and "art_sim.worker.serve" in smoke and "alembic" in smoke


def test_scorecard_sarif_upload_requires_a_public_default_branch() -> None:
    steps = _yaml(".github/workflows/scorecard.yml")["jobs"]["analysis"]["steps"]
    upload = next(step for step in steps if "upload-sarif" in step.get("uses", ""))
    assert upload["if"] == "github.event.repository.private == false && github.ref == format('refs/heads/{0}', github.event.repository.default_branch)"


def test_supabase_and_rehearsal_overlays_cover_the_worker() -> None:
    supabase = _yaml("deploy/supabase/docker-compose.supabase.yml")["services"]
    assert supabase["worker"]["volumes"] == supabase["api"]["volumes"]
    assert supabase["worker"]["environment"] == supabase["api"]["environment"]
    assert supabase["worker"]["environment"]["ART_DATABASE_POOL_MAX"] == "8"
    rehearsal = _yaml("deploy/dev-idp/docker-compose.rehearsal.yml")["services"]
    for service in ("api", "worker"):
        mounts = [v for v in rehearsal[service]["volumes"] if v.endswith(":/run/secrets:ro")]
        assert len(mounts) == 1 and "/secrets/app:/run/secrets:ro" in mounts[0]
        assert "/secrets/owner" not in str(rehearsal[service]["volumes"])
    assert rehearsal["migrate"]["volumes"] == ["./deploy/dev-idp/.rehearsal/secrets/owner:/run/secrets:ro"]
    script = _text("deploy/dev-idp/rehearse.sh")
    assert "scripts/rehearse_mvp_pilot.py" in script and '"${arguments[@]}"' in script
    assert "--keep" in script and "--remove-orphans" not in script


# --- Helm renders -----------------------------------------------------------------------------


def _render(*extra: str) -> list[dict[str, Any]]:
    out = subprocess.run(
        ["helm", "template", "rel", str(CHART), "--set", "image.tag=test", *extra],
        check=True, capture_output=True, text=True,
    ).stdout
    return [d for d in yaml.safe_load_all(out) if d]


@needs_helm
def test_extra_egress_ports_reach_the_api_job_and_worker_policies() -> None:
    docs = _render(
        "--set", "networkPolicy.extraEgressPorts[0].port=8200",
        "--set", "networkPolicy.extraEgressPorts[1].port=6380",
        "--set", "networkPolicy.extraEgressPorts[1].protocol=UDP",
    )
    policies = [d for d in docs if d["kind"] == "NetworkPolicy"]
    assert len(policies) == 3  # api, jobs, worker
    for policy in policies:
        ports = [(p["port"], p["protocol"]) for rule in policy["spec"]["egress"] for p in rule["ports"]]
        assert (8200, "TCP") in ports and (6380, "UDP") in ports
    assert not any(d["kind"] == "Deployment" and d["metadata"]["name"].endswith("-console") for d in docs)
    default = [p for d in _render() if d["kind"] == "NetworkPolicy" for rule in d["spec"]["egress"] for p in rule["ports"]]
    assert 8200 not in [p["port"] for p in default]


@needs_helm
def test_console_is_off_by_default_and_needs_the_ingress_and_an_image_when_enabled() -> None:
    assert not [d for d in _render() if d["metadata"]["name"].endswith("-console")]
    refused = subprocess.run(
        ["helm", "template", "rel", str(CHART), "--set", "image.tag=test", "--set", "console.enabled=true"],
        capture_output=True, text=True, check=False,
    )
    assert refused.returncode != 0 and "console.enabled requires ingress.enabled" in refused.stderr
    no_image = subprocess.run(
        ["helm", "template", "rel", str(CHART), "--set", "image.tag=test", "--set", "console.enabled=true",
         "--set", "ingress.enabled=true"],
        capture_output=True, text=True, check=False,
    )
    assert no_image.returncode != 0 and "console.image" in no_image.stderr


@needs_helm
def test_console_is_routed_same_origin_with_the_api_and_stays_isolated() -> None:
    docs = _render(
        "--set", "console.enabled=true", "--set", "ingress.enabled=true",
        "--set", "console.image.repository=registry.example/art-sim-console", "--set", "console.image.digest=sha256:" + "a" * 64,
    )
    ingress = next(d for d in docs if d["kind"] == "Ingress")
    routes = {p["path"]: p["backend"]["service"]["name"] for p in ingress["spec"]["rules"][0]["http"]["paths"]}
    assert routes == {"/api": "rel-art-sim", "/health": "rel-art-sim", "/": "rel-art-sim-console"}
    api = next(d for d in docs if d["kind"] == "Deployment" and d["metadata"]["name"] == "rel-art-sim")
    console = next(d for d in docs if d["kind"] == "Deployment" and d["metadata"]["name"] == "rel-art-sim-console")
    selector = api["spec"]["selector"]["matchLabels"]
    assert not selector.items() <= console["spec"]["template"]["metadata"]["labels"].items()  # not behind the API Service/PDB
    container = console["spec"]["template"]["spec"]["containers"][0]
    assert container["image"] == "registry.example/art-sim-console@sha256:" + "a" * 64
    assert "/etc/caddy/Caddyfile.static" in container["command"]
    assert container["securityContext"]["readOnlyRootFilesystem"] is True
    policy = next(d for d in docs if d["kind"] == "NetworkPolicy" and d["metadata"]["name"] == "rel-art-sim-console")
    assert "egress" not in policy["spec"] and "Egress" in policy["spec"]["policyTypes"]  # deny-all egress


def test_ci_steps_that_pipe_fail_when_the_piped_command_fails() -> None:
    # bash without pipefail takes `tee`'s exit status, hiding a failing --fail-on-skip gate.
    assert _yaml(".github/workflows/ci.yml")["defaults"]["run"]["shell"] == "bash"


def test_secrets_never_enter_the_api_build_context() -> None:
    ignored = _text(".dockerignore").split()
    assert "deploy/secrets" in ignored and "deploy/dev-idp/.rehearsal" in ignored
