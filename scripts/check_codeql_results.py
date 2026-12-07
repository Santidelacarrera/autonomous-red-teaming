"""Fail CI unless bounded CodeQL SARIF reports exist and contain zero findings."""

from __future__ import annotations

import argparse
import json
import os
import stat
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Literal, Never

MAX_BYTES = 32 * 1024 * 1024


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields: dict[str, object] = {}
    for key, value in pairs:
        if key in fields:
            raise ValueError("Duplicate SARIF field")
        fields[key] = value
    return fields


def _invalid_number(value: str) -> Never:
    raise ValueError("Nonfinite SARIF number")


@dataclass(frozen=True)
class GateResult:
    status: Literal["passed", "failed"]
    reason: str
    files: int = 0
    findings: int = 0


def check_directory(directory: Path) -> GateResult:
    """Inspect reports without printing paths, locations or untrusted messages."""
    files: list[Path] = []
    findings = 0
    try:
        if directory.is_symlink() or not directory.is_dir():
            raise ValueError("Missing directory")
        files = sorted(directory.glob("*.sarif"))
        if not 1 <= len(files) <= 8:
            raise ValueError("Report count")
        for path in files:
            descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            with os.fdopen(descriptor, "rb") as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    raise ValueError("Report type")
                encoded = stream.read(MAX_BYTES + 1)
            if len(encoded) > MAX_BYTES:
                raise ValueError("Report bytes")
            report = json.loads(encoded, object_pairs_hook=_unique_fields, parse_constant=_invalid_number)
            if not isinstance(report, dict) or report.get("version") != "2.1.0":
                raise ValueError("SARIF version")
            runs = report.get("runs")
            if not isinstance(runs, list) or not 1 <= len(runs) <= 8:
                raise ValueError("Report runs")
            for run in runs:
                if not isinstance(run, dict) or run.get("tool", {}).get("driver", {}).get("name") != "CodeQL":
                    raise ValueError("Analysis tool")
                results = run.get("results", [])
                invocations = run.get("invocations", [])
                if not isinstance(results, list) or not all(isinstance(item, dict) for item in results):
                    raise ValueError("Analysis results")
                if not isinstance(invocations, list) or any(not isinstance(item, dict) or item.get("executionSuccessful") is False for item in invocations):
                    raise ValueError("Analysis unsuccessful")
                findings += len(results)
    except (OSError, ValueError, TypeError, AttributeError, RecursionError):
        return GateResult("failed", "missing-or-invalid-report", len(files), findings)
    return GateResult("failed", "findings-present", len(files), findings) if findings else GateResult("passed", "zero-findings", len(files))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    result = check_directory(parser.parse_args().directory)
    print(json.dumps({"format": "art-codeql-gate-v1", **asdict(result)}, sort_keys=True))
    return 0 if result.status == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
