"""Exercise real Bash cleanup failure paths with Docker replaced by an offline stub."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest


def _bash() -> str:
    if os.name == "nt":
        candidate = Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "Git/bin/bash.exe"
        if candidate.exists():
            return str(candidate)
        pytest.skip("Git Bash required for offline shell recovery tests on Windows")
    candidate_name = shutil.which("bash")
    if candidate_name is None:
        pytest.skip("Bash is unavailable")
    return candidate_name


@pytest.mark.parametrize(
    ("failure", "expected_cleanup"),
    [
        ("network", []),
        ("container", ["network rm created-network-id"]),
        ("migration", ["rm -f created-source-id", "network rm created-network-id"]),
    ],
)
def test_failure_cleanup_removes_only_resources_created_by_this_run(
    tmp_path: Path, failure: str, expected_cleanup: list[str]
) -> None:
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    docker = fake_bin / "docker"
    docker.write_text(
        """#!/usr/bin/env bash
set -euo pipefail
printf '%s\\n' "$*" >> "$DRILL_TEST_LOG"
case "$1 $2" in
  'network create')
    [ "$DRILL_TEST_FAILURE" != network ] || exit 23
    echo created-network-id ;;
  'run -d')
    [ "$DRILL_TEST_FAILURE" != container ] || exit 23
    echo created-source-id ;;
  'logs '*)
    printf '%s\\n' 'database system is ready to accept connections' 'database system is ready to accept connections' ;;
  'port created-source-id') echo '127.0.0.1:55433' ;;
esac
""",
        encoding="utf-8",
        newline="\n",
    )
    docker.chmod(0o755)
    # Stop before running migrations: this test must never contact PostgreSQL.
    python_stub = fake_bin / "python"
    python_stub.write_text("#!/usr/bin/env bash\nexit 24\n", encoding="utf-8", newline="\n")
    python_stub.chmod(0o755)
    script = Path(__file__).resolve().parents[2] / "scripts/backup_restore_drill.sh"
    log_file = tmp_path / "docker.log"
    environment = dict(os.environ, DRILL_TEST_FAILURE=failure, DRILL_TEST_LOG=log_file.as_posix())
    convert = '$(cygpath -u "$1")' if os.name == "nt" else "$1"
    script_path = '$(cygpath -u "$2")' if os.name == "nt" else "$2"
    command = [
        _bash(), "--noprofile", "--norc", "-c",
        f'export PATH="{convert}:$PATH"; exec bash "{script_path}"',
        "drill-test", str(fake_bin), str(script),
    ]
    completed = subprocess.run(command, env=environment, capture_output=True, text=True, timeout=30, check=False)
    assert completed.returncode == (24 if failure == "migration" else 23), completed.stderr
    calls = log_file.read_text(encoding="utf-8").splitlines()
    cleanups = [call for call in calls if call.startswith(("rm ", "network rm "))]
    assert cleanups == expected_cleanup
    assert not any("rm -f art-sim-dr-drill" in call for call in calls)
    if failure == "migration":
        create = next(call for call in calls if call.startswith("run -d "))
        assert "-p 127.0.0.1::5432" in create
        assert "art-sim-dr-drill-source-" in create
