"""Convert read-only cloud/cluster exports into inventory bundles and (optionally) import them.

The platform never connects to your infrastructure or holds cloud credentials: you run the exports
with your own tooling, and this script converts the saved JSON and posts it to the API.

    aws ec2 describe-instances        > ec2.json
    aws ec2 describe-security-groups  > sg.json
    aws rds describe-db-instances     > rds.json
    aws iam list-roles                > roles.json
    kubectl get nodes,pods,services,ingresses -A -o json > k8s.json

    python scripts/inventory_sync.py --ec2 ec2.json --security-groups sg.json --rds rds.json \
        --iam-roles roles.json --kubernetes k8s.json --dry-run
    ART_API_TOKEN=... python scripts/inventory_sync.py --api https://art.example.com --ec2 ec2.json ...

Without ``--api`` (or with ``--dry-run``) nothing is sent; the script prints what it would import and
every warning (references that could not be resolved). The bearer token is read from the environment
variable named by ``--token-env`` (default ``ART_API_TOKEN``) and is never printed. Plain HTTP is
refused except for localhost. Re-running with a fresh export is safe: asset ids are deterministic, so
the import updates the same assets.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

from art_sim.domain.models import Environment
from art_sim.inventory.importers import (
    Converted,
    ImportConversionError,
    convert_aws,
    convert_kubernetes,
    load_export,
    to_bundles,
)
from art_sim.inventory.models import InventoryBundle

MAX_BODY_BYTES = 60_000  # the API rejects bodies over 64 KiB


def build(args: argparse.Namespace) -> Converted:
    environment = Environment(args.environment)
    exports: dict[str, Any] = {
        name: load_export(Path(value)) for name, value in (
            ("ec2", args.ec2), ("security_groups", args.security_groups), ("rds", args.rds),
            ("iam_roles", args.iam_roles), ("s3", args.s3), ("inspector", args.inspector),
        ) if value
    }
    converted = Converted()
    if exports:
        converted.merge(convert_aws(environment=environment, **exports))
    if args.kubernetes:
        converted.merge(convert_kubernetes(load_export(Path(args.kubernetes)), environment=environment, cluster=args.cluster))
    if not converted.assets:
        raise ImportConversionError("no input produced any asset; pass at least one export")
    return converted


def _split(bundle: InventoryBundle) -> list[InventoryBundle]:
    """Halve a bundle until each serialized body fits the API limit."""
    if len(bundle.model_dump_json().encode()) <= MAX_BODY_BYTES:
        return [bundle]
    for name in ("assets", "relationships", "findings"):
        items = getattr(bundle, name)
        if len(items) > 1:
            half = len(items) // 2
            return _split(InventoryBundle(**{name: items[:half]})) + _split(InventoryBundle(**{name: items[half:]}))
    raise ImportConversionError("a single record exceeds the request size limit")


def send(api: str, token: str, bundles: list[InventoryBundle]) -> dict[str, int]:
    totals = {"assets_added": 0, "relationships_added": 0, "findings_added": 0}
    with httpx.Client(base_url=api.rstrip("/"), timeout=30.0, headers={"Authorization": f"Bearer {token}"}) as client:
        for bundle in bundles:
            for part in _split(bundle):
                response = client.post("/api/v1/inventory/import", content=part.model_dump_json(), headers={"Content-Type": "application/json"})
                if response.status_code != 201:
                    code = response.json().get("error", {}).get("code", "?") if response.headers.get("content-type", "").startswith("application/json") else "?"
                    raise SystemExit(f"import refused: HTTP {response.status_code} {code} (request id {response.headers.get('X-Request-ID', '-')})")
                for key in totals:
                    totals[key] += int(response.json()[key])
    return totals


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for flag in ("ec2", "security-groups", "rds", "iam-roles", "s3", "inspector", "kubernetes"):
        parser.add_argument(f"--{flag}", help=f"path to the {flag} export (JSON)")
    parser.add_argument("--cluster", default="cluster", help="cluster name used to namespace Kubernetes resource ids")
    parser.add_argument("--environment", default="production", choices=[e.value for e in Environment])
    parser.add_argument("--api", help="API base URL; omit for a dry run")
    parser.add_argument("--token-env", default="ART_API_TOKEN", help="environment variable holding the bearer token")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    try:
        converted = build(args)
        bundles = to_bundles(converted)
    except (ImportConversionError, OSError, ValueError) as exc:
        print(f"conversion failed: {exc}", file=sys.stderr)
        return 1
    print(f"converted: {len(converted.assets)} assets, {len(converted.relationships)} relationships, {len(converted.findings)} findings in {len(bundles)} bundle(s)")
    for warning in converted.warnings:
        print(f"warning: {warning}", file=sys.stderr)
    if args.dry_run or not args.api:
        print("dry run: nothing was sent")
        return 0
    parts = urlsplit(args.api)
    if parts.scheme != "https" and parts.hostname not in {"localhost", "127.0.0.1", "::1"}:
        print("refusing to send a bearer token over plain HTTP", file=sys.stderr)
        return 2
    token = os.environ.get(args.token_env)
    if not token:
        print(f"set {args.token_env} to a bearer token", file=sys.stderr)
        return 2
    totals = send(args.api, token, bundles)
    print(json.dumps(totals))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
