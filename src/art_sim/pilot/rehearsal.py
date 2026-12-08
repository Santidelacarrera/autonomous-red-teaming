"""Run the production composition in an isolated, disposable local Docker project.

Generated fixture credentials never appear in public diagnostics. This orchestrator
accepts no customer DSN, endpoint, token or identity-provider configuration.
"""
from __future__ import annotations

import argparse
import asyncio
import copy
import json
import os
import re
import secrets
import shutil
import subprocess  # nosec B404
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Never
from uuid import uuid4

import httpx
import yaml  # type: ignore[import-untyped, unused-ignore]

from art_sim.pilot.fixtures import PilotCredentials, pilot_realm
from art_sim.pilot.journey import PilotCheckError, PilotJourney

LABEL = "art.pilot.run"
MAX_REPORT_BYTES = 512 * 1024
ROOT = Path(__file__).resolve().parents[3]
KEYCLOAK_IMAGE = "quay.io/keycloak/keycloak:26.0@sha256:09a381c715ab0b111835b70f2905955274843a219c6f27efb348e4d9f4086858"
# This one-shot, networkless container installs only these generated fixtures. Host
# input stays 0600; runtime readers receive distinct owner-only, read-only volumes.
FIXTURE_INSTALLER = """
import os
import stat
import sys
from pathlib import Path

source, target = Path(sys.argv[1]), Path(sys.argv[2])
app_uid, idp_uid = int(sys.argv[3]), int(sys.argv[4])
if min(app_uid, idp_uid) < 1:
    raise SystemExit("Fixture identities must be non-root")
groups = (
    ("app", app_uid, (("secrets/app/ART_SIM_APPROVAL_SECRET", "ART_SIM_APPROVAL_SECRET"),
                      ("secrets/app/ART_DATABASE_DSN", "ART_DATABASE_DSN"),
                      ("secrets/app/ART_BROKER_CREDENTIAL", "ART_BROKER_CREDENTIAL"))),
    ("owner", app_uid, (("secrets/owner/ART_DATABASE_MIGRATION_DSN", "ART_DATABASE_MIGRATION_DSN"),)),
    ("idp", idp_uid, (("realm-art.json", "realm-art.json"),
                      ("certs/key.pem", "key.pem"), ("certs/cert.pem", "cert.pem"))),
    ("ca", app_uid, (("certs/cert.pem", "cert.pem"),)),
)
try:
    for name, uid, files in groups:
        directory = target / name
        for incoming, outgoing in files:
            descriptor = os.open(source / incoming, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(descriptor, "rb") as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    raise ValueError("Fixture input must be regular")
                content = stream.read(524289)
            if not content or len(content) > 524288:
                raise ValueError("Fixture byte budget")
            descriptor = os.open(directory / outgoing, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
                os.fchmod(stream.fileno(), 0o400)
                os.fchown(stream.fileno(), uid, -1)
        directory.chmod(0o500)
        os.chown(directory, uid, -1)
except Exception:
    raise SystemExit("Fixture initialization failed") from None
"""
SAFE_STAGES = frozenset({"initialization", "workspace", "local-docker", "project-collision", "fresh-fixtures",
    "lab-certificate", "production-compose-start", "loopback-origins", "loopback-port-binding", "readiness",
    "readiness-deadline", "runtime-preflight", "journey", "cleanup", "cleanup-identifiers", "report-byte-budget",
    "report-directory", "report-already-exists", "external-database-refused"})


class RehearsalError(Exception):
    """Only a fixed stage identifier may reach the public report."""

    def __init__(self, stage: str) -> None:
        self.stage = stage if stage in SAFE_STAGES else "initialization"
        super().__init__(self.stage)


def _new_file(path: Path, content: bytes) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())
    if os.name == "posix":
        path.chmod(0o600)


def publish_report(path: Path, report: dict[str, object]) -> None:
    """Atomically publish a bounded private receipt without replacing an existing file."""
    encoded = (json.dumps(report, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    if len(encoded) > MAX_REPORT_BYTES:
        raise RehearsalError("report-byte-budget")
    if not path.parent.is_dir() or any(parent.is_symlink() for parent in (path.parent, *path.parent.parents)):
        raise RehearsalError("report-directory")
    descriptor, temporary = tempfile.mkstemp(prefix=".pilot-report-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, path, follow_symlinks=False)
        if os.name == "posix":
            directory = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        Path(temporary).unlink(missing_ok=True)


def compose_configuration(root: Path, work: Path, credentials: PilotCredentials, run_id: str) -> dict[str, Any]:
    """Clone production controls while replacing only lab identities, mounts and bindings."""
    config: dict[str, Any] = copy.deepcopy(yaml.safe_load((root / "docker-compose.prod.yml").read_text(encoding="utf-8")))
    services = config["services"]
    services.pop("intel-fetch", None)
    image = f"art-sim-pilot:{run_id}"
    app_mount = {"type": "volume", "source": "pilot-app-secrets", "target": "/run/secrets", "read_only": True}
    ca_mount = {"type": "volume", "source": "pilot-idp-ca", "target": "/run/idp-ca", "read_only": True}
    for name in ("api", "worker", "migrate"):
        services[name]["image"] = image
        services[name]["restart"] = "no"
        services[name].pop("ports", None)
    services["api"]["build"] = {"context": str(root), "no_cache": True,
                                "labels": {LABEL: run_id, "com.docker.compose.project": "art-pilot-" + run_id}}
    for name in ("api", "worker"):
        service = services[name]
        service["environment"].update({
            "ART_OIDC_ISSUER": "https://keycloak:8443/realms/art",
            "ART_OIDC_JWKS_URL": "https://keycloak:8443/realms/art/protocol/openid-connect/certs",
            "ART_OIDC_MFA_CLAIM": "amr", "ART_OIDC_MFA_VALUES": "otp",
            "ART_CORS_ALLOWED_ORIGINS": "https://localhost", "SSL_CERT_FILE": "/run/idp-ca/cert.pem",
        })
        service["volumes"] = [app_mount, ca_mount, "app-var:/app/var", "intel-data:/app/var/intel:ro"]
    services["api"]["environment"]["ART_AUDIT_PATH"] = "/app/var/audit/pilot-api.jsonl"
    services["worker"]["environment"]["ART_AUDIT_PATH"] = "/app/var/audit/pilot-worker.jsonl"
    services["api"]["ports"] = ["127.0.0.1::8080"]
    services["api"]["depends_on"]["keycloak"] = {"condition": "service_started"}
    peer = copy.deepcopy(services["api"])
    peer.pop("build", None)
    peer["environment"]["ART_AUDIT_PATH"] = "/app/var/audit/pilot-peer.jsonl"
    services["api-peer"] = peer
    services["migrate"]["volumes"] = [{"type": "volume", "source": "pilot-owner-secrets", "target": "/run/secrets", "read_only": True}]
    role = services["db-roles"]
    role["environment"]["PGPASSWORD"] = credentials.owner_password
    role["entrypoint"] = ["psql", "-v", "ON_ERROR_STOP=1", "-h", "postgres", "-U", "artsim", "-d", "artsim", "-v", "app_role=artsim_app", "-v", f"app_password={credentials.app_password}", "-f", "/app-role.sql"]
    role["volumes"] = [{"type": "bind", "source": str(root / "deploy/postgres/app-role.sql"), "target": "/app-role.sql", "read_only": True}]
    services["postgres"]["environment"]["POSTGRES_PASSWORD"] = credentials.owner_password
    services["otel-collector"]["volumes"] = [{"type": "bind", "source": str(root / "deploy/otel-collector.yaml"), "target": "/etc/otelcol/config.yaml", "read_only": True}]
    services["keycloak"] = {
        "image": KEYCLOAK_IMAGE,
        "command": ["start-dev", "--import-realm", "--hostname=https://keycloak:8443", "--https-port=8443", "--http-enabled=false", "--https-certificate-file=/opt/keycloak/data/import/cert.pem", "--https-certificate-key-file=/opt/keycloak/data/import/key.pem"],
        "ports": ["127.0.0.1::8443"], "security_opt": ["no-new-privileges:true"],
        "volumes": [{"type": "volume", "source": "pilot-idp-fixtures", "target": "/opt/keycloak/data/import", "read_only": True}],
    }
    fixture_volumes = {"app": "pilot-app-secrets", "owner": "pilot-owner-secrets",
                       "idp": "pilot-idp-fixtures", "ca": "pilot-idp-ca"}
    services["pilot-fixture-init"] = {
        "image": image, "user": "0:0", "network_mode": "none", "read_only": True,
        "cap_drop": ["ALL"], "cap_add": ["CHOWN", "DAC_OVERRIDE"],
        "security_opt": ["no-new-privileges:true"], "restart": "no",
        "healthcheck": {"disable": True}, "pids_limit": 32, "mem_limit": "64m",
        "command": ["python", "-c", FIXTURE_INSTALLER, "/source", "/installed", "10001", "1000"],
        "volumes": [{"type": "bind", "source": str(work), "target": "/source", "read_only": True},
                    *[{"type": "volume", "source": volume, "target": "/installed/" + name}
                      for name, volume in fixture_volumes.items()]],
    }
    for name in ("api", "api-peer", "worker", "migrate", "keycloak"):
        services[name].setdefault("depends_on", {})["pilot-fixture-init"] = {"condition": "service_completed_successfully"}
    config["volumes"].update({volume: None for volume in fixture_volumes.values()})
    for service in services.values():
        service.setdefault("labels", {})[LABEL] = run_id
        service.pop("container_name", None)
    for volume in config["volumes"].values():
        if volume is not None:
            volume.setdefault("labels", {})[LABEL] = run_id
    config["volumes"] = {name: {"labels": {LABEL: run_id}} for name in config["volumes"]}
    config["networks"] = {"default": {"labels": {LABEL: run_id}}}
    return config


class PilotRehearsal:
    def __init__(self, *, root: Path = ROOT, keep: bool = False) -> None:
        self.root, self.keep = root.resolve(), keep
        self.run_id = uuid4().hex
        self.project = "art-pilot-" + self.run_id
        self.work = self.root / "var" / ("pilot-run-" + self.run_id)
        self.credentials = PilotCredentials.fresh()
        self.stage = "initialization"
        self.started = False

    def _command(self, arguments: list[str], *, timeout: int = 30, capture: bool = False) -> str:
        allowed = (arguments[:2] == ["openssl", "req"] or len(arguments) >= 2
                   and arguments[0] == "docker" and arguments[1] in {"compose", "context", "info", "ps", "rm", "network", "volume", "image"})
        if not allowed:
            raise RehearsalError(self.stage)
        with (self.work / "private-process.log").open("ab") as log:
            # Allowlisted tools, generated paths and validated owned IDs; no shell.
            result = subprocess.run(arguments, cwd=self.root, stdout=subprocess.PIPE if capture else log,  # nosec B603
                                    stderr=log, timeout=timeout, check=False)
            if result.returncode:
                raise RehearsalError(self.stage)
            if capture:
                output = result.stdout
                if len(output) > 65_536:
                    raise RehearsalError(self.stage)
                return output.decode("utf-8").strip()
        return ""

    def _compose(self, *arguments: str, timeout: int = 30, capture: bool = False) -> str:
        return self._command(["docker", "compose", "--ansi", "never", "--env-file", str(self.work / "empty.env"), "--project-directory", str(self.root), "-p", self.project, "-f", str(self.work / "compose.yml"), *arguments], timeout=timeout, capture=capture)

    def prepare(self) -> None:
        self.stage = "workspace"
        variable = self.root / "var"
        if variable.is_symlink() or variable.resolve().parent != self.root:
            raise RehearsalError(self.stage)
        variable.mkdir(exist_ok=True)
        self.work.mkdir(mode=0o700)
        _new_file(self.work / "owner.json", json.dumps({"run_id": self.run_id}).encode())
        _new_file(self.work / "private-process.log", b"")
        for directory in ("certs", "secrets", "secrets/app", "secrets/owner"):
            (self.work / directory).mkdir(mode=0o700)
            if os.name == "posix":
                (self.work / directory).chmod(0o700)
        self.stage = "local-docker"
        host = os.getenv("DOCKER_HOST", "")
        if host and not host.startswith(("unix://", "npipe://")):
            raise RehearsalError(self.stage)
        endpoint = json.loads(self._command(["docker", "context", "inspect", "--format", "{{json .Endpoints.docker.Host}}"], capture=True))
        if not isinstance(endpoint, str) or not endpoint.startswith(("unix://", "npipe://")):
            raise RehearsalError(self.stage)
        self._command(["docker", "info", "--format", "{{.ServerVersion}}"], capture=True)
        for listing in (["ps", "-aq"], ["network", "ls", "-q"], ["volume", "ls", "-q"], ["image", "ls", "-q"]):
            if self._command(["docker", *listing, "--filter", f"label=com.docker.compose.project={self.project}"], capture=True):
                raise RehearsalError("project-collision")
        self.stage = "fresh-fixtures"
        _new_file(self.work / "empty.env", b"")
        realm = pilot_realm(json.loads((self.root / "deploy/dev-idp/realm-art.json").read_text(encoding="utf-8")), self.credentials)
        _new_file(self.work / "realm-art.json", json.dumps(realm).encode())
        for name, value in {
            "ART_SIM_APPROVAL_SECRET": secrets.token_hex(32),
            "ART_DATABASE_DSN": f"postgresql://artsim_app:{self.credentials.app_password}@postgres:5432/artsim",
            "ART_BROKER_CREDENTIAL": "redis://redis:6379/1",
        }.items():
            _new_file(self.work / "secrets/app" / name, value.encode())
        _new_file(self.work / "secrets/owner/ART_DATABASE_MIGRATION_DSN", f"postgresql://artsim:{self.credentials.owner_password}@postgres:5432/artsim".encode())
        self.stage = "lab-certificate"
        self._command(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-keyout", str(self.work / "certs/key.pem"), "-out", str(self.work / "certs/cert.pem"), "-subj", "/CN=keycloak", "-addext", "subjectAltName=DNS:keycloak,DNS:localhost,IP:127.0.0.1"], timeout=30)
        if os.name == "posix":
            (self.work / "certs/key.pem").chmod(0o600)
            (self.work / "certs/cert.pem").chmod(0o600)
        config = compose_configuration(self.root, self.work, self.credentials, self.run_id)
        _new_file(self.work / "compose.yml", yaml.safe_dump(config, sort_keys=False).encode())

    def _origin(self, service: str, port: int, scheme: str = "http") -> str:
        binding = self._compose("port", service, str(port), capture=True)
        match = re.fullmatch(r"127\.0\.0\.1:([1-9][0-9]{0,4})", binding)
        if match is None or int(match[1]) > 65_535:
            raise RehearsalError("loopback-port-binding")
        return f"{scheme}://127.0.0.1:{match[1]}"

    async def _ready(self, origins: tuple[str, str]) -> None:
        deadline = time.monotonic() + 300
        async with httpx.AsyncClient(timeout=3, follow_redirects=False, trust_env=False) as client:
            while time.monotonic() < deadline:
                ready = True
                for origin in origins:
                    try:
                        response = await client.get(origin + "/readiness")
                        body = response.json() if len(response.content) <= 65_536 else {}
                        ready = ready and response.status_code == 200 and body.get("status") == "ok" and len(body.get("checks", {})) >= 10 and all(value == "ok" for value in body["checks"].values())
                    except (httpx.HTTPError, ValueError, KeyError):
                        ready = False
                if ready:
                    return
                await asyncio.sleep(2)
        raise RehearsalError("readiness-deadline")

    def worker_signals(self) -> dict[str, int]:
        """Expose only fixed lifecycle counters, never raw logs or exception text."""
        try:
            output = self._compose("logs", "--no-color", "--no-log-prefix", "--tail", "200", "worker", capture=True)
        except (OSError, ValueError, RehearsalError, subprocess.SubprocessError):
            return {"diagnostics-unavailable": 1}
        patterns = {
            "waiting-approval": r"Job settled: waiting_approval$",
            "succeeded": r"Job settled: succeeded$",
            "not-claimed": r"Job settled: not_claimed$",
            "lease-lost": r"Job settled: lease_lost$",
            "dependency-unavailable": r"Job failed \(DependencyUnavailableError\) on delivery [0-9]+(?:; dependency_category=(?:permission|integrity|schema|connectivity|unavailable))?$",
            "receive-failure": r"Broker receive failed$",
            "settlement-failure": r"Could not settle broker delivery$",
        }
        for category in ("permission", "integrity", "schema", "connectivity"):
            patterns["database-" + category] = rf"Job failed \(DependencyUnavailableError\) on delivery [0-9]+; dependency_category={category}$"
        return {key: len(re.findall(pattern, output, re.MULTILINE)) for key, pattern in patterns.items()}

    def cleanup_resources(self) -> bool:
        """Remove immutable IDs selected only by this run's unguessable ownership label."""
        complete = True
        for kind, listing, deletion in (("container", ["ps", "-aq"], ["rm", "-f"]),
                                         ("network", ["network", "ls", "-q"], ["network", "rm"]),
                                         ("volume", ["volume", "ls", "-q"], ["volume", "rm"]),
                                         ("image", ["image", "ls", "-q"], ["image", "rm"])):
            try:
                output = self._command(["docker", *listing, "--filter", f"label={LABEL}={self.run_id}", "--filter", f"label=com.docker.compose.project={self.project}"], capture=True)
                identifiers = output.splitlines()
                pattern = r"[0-9a-f]{12,64}" if kind != "volume" else r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}"
                if len(identifiers) > 32 or any(re.fullmatch(pattern, item) is None for item in identifiers):
                    raise RehearsalError("cleanup-identifiers")
                if identifiers:
                    self._command(["docker", *deletion, *identifiers], timeout=60)
            except (OSError, ValueError, RehearsalError, subprocess.SubprocessError):
                complete = False
        return complete

    def cleanup_work(self) -> bool:
        # Windows recursive deletion is restricted to a resolved, owned child of
        # this checkout's var directory. No enumerated path is passed to another shell.
        variable = self.root / "var"
        if (variable.is_symlink() or self.work.is_symlink() or self.work.resolve().parent != variable.resolve()
            or variable.resolve().parent != self.root or self.work.name != "pilot-run-" + self.run_id):
            return False
        try:
            with (self.work / "owner.json").open("rb") as owner:
                if json.loads(owner.read(256)) != {"run_id": self.run_id}:
                    return False
            shutil.rmtree(self.work)
            return True
        except (OSError, ValueError):
            return False

    async def run(self) -> dict[str, object]:
        report: dict[str, object] = {"format": "art-pilot-acceptance-v1", "status": "failed", "scope": "isolated-compose-production-rehearsal", "customer_production_ready": False, "checks": []}
        interrupted = False
        journey: PilotJourney | None = None
        try:
            if "ART_REHEARSAL_EXTERNAL_DSN_FILE" in os.environ:
                raise RehearsalError("external-database-refused")
            await asyncio.to_thread(self.prepare)
            self.stage = "production-compose-start"
            self.started = True
            await asyncio.to_thread(self._compose, "up", "-d", "--build", "api", "api-peer", "worker", "keycloak", timeout=1000)
            self.stage = "loopback-origins"
            api, peer = await asyncio.to_thread(self._origin, "api", 8080), await asyncio.to_thread(self._origin, "api-peer", 8080)
            idp = await asyncio.to_thread(self._origin, "keycloak", 8443, "https")
            self.stage = "readiness"
            await self._ready((api, peer))
            self.stage = "runtime-preflight"
            await asyncio.to_thread(self._compose, "exec", "-T", "api", "python", "scripts/check_mvp_readiness.py", "--profile", "production", "--check-files", timeout=30)
            self.stage = "journey"
            journey = PilotJourney(api, peer, idp, self.work / "certs/cert.pem", self.credentials, self.work)
            report = await asyncio.wait_for(journey.run(), timeout=180)
            report["checks"] = [{"check": "runtime-preflight", "status": "passed"}, *journey.checks]
        except PilotCheckError as error:
            report.update({"failure_stage": "journey", "failed_check": error.check_id})
            if error.status_code is not None:
                report["response_status"] = error.status_code
            if journey is not None:
                report["checks"] = journey.checks
        except (Exception, KeyboardInterrupt) as error:  # noqa: BLE001
            # Public diagnostics never include process output, exception text or config.
            report["failure_stage"] = error.stage if isinstance(error, RehearsalError) else self.stage
            interrupted = isinstance(error, KeyboardInterrupt)
        finally:
            if self.started and report.get("status") != "passed" and journey is not None:
                report["worker_signals"] = await asyncio.to_thread(self.worker_signals)
            if self.started and not self.keep:
                self.stage = "cleanup"
                clean = await asyncio.to_thread(self.cleanup_resources)
                report["resources_cleaned"] = clean
                if not clean:
                    report.update({"status": "failed", "cleanup_required": True})
            else:
                clean = not self.started
                report["resources_cleaned"] = clean
            if self.work.exists() and not self.keep and clean:
                removed = await asyncio.to_thread(self.cleanup_work)
                report["private_work_removed"] = removed
                if not removed:
                    report.update({"status": "failed", "cleanup_required": True, "retained_private_work": "var/" + self.work.name})
            elif self.work.exists():
                report["retained_private_work"] = "var/" + self.work.name
            report.update({"run_id": self.run_id, "compose_project": self.project, "created_at": datetime.now(UTC).isoformat(), "interrupted": interrupted})
        return report


class _SafeParser(argparse.ArgumentParser):
    def error(self, message: str) -> Never:
        self.exit(2, "Invalid pilot arguments; use --help for supported options.\n")


def main(argv: list[str] | None = None) -> int:
    parser = _SafeParser(description=__doc__)
    parser.add_argument("--output", help="New JSON receipt file; existing files are never overwritten")
    parser.add_argument("--keep", action="store_true", help="Keep only this run's disposable resources and private configuration")
    arguments = parser.parse_args(argv)
    rehearsal = PilotRehearsal(keep=arguments.keep)
    output = Path(arguments.output).absolute() if arguments.output else ROOT / "var" / ("pilot-acceptance-" + rehearsal.run_id + ".json")
    try:
        if output.exists() or output.is_symlink():
            raise RehearsalError("report-already-exists")
        report = asyncio.run(rehearsal.run())
        publish_report(output, report)
    except Exception:  # noqa: BLE001
        print(json.dumps({"format": "art-pilot-acceptance-v1", "status": "failed", "scope": "isolated-compose-production-rehearsal", "customer_production_ready": False, "checks": [], "failure_stage": "report-or-orchestrator"}, sort_keys=True))
        return 2
    print(json.dumps(report, sort_keys=True))
    return 0 if report.get("status") == "passed" else 130 if report.get("interrupted") else 2
