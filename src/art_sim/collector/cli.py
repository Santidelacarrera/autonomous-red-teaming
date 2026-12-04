"""Validate structured observations locally, then explicitly deliver resumable batches."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import sys
from pathlib import Path
from typing import Never

from art_sim.collector.checkpoint import deliver
from art_sim.collector.client import CollectorClient, CollectorError, normalize_origin
from art_sim.collector.input import CollectorInputError, prepare_input


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> Never:
        # argparse normally echoes invalid arguments, which could be an accidentally pasted token.
        self.exit(2, "Invalid collector arguments. Use --help for supported options.\n")


def _token(args: argparse.Namespace) -> str:
    if args.token_file is not None:
        try:
            if not Path(args.token_file).is_file():
                raise ValueError("Credential must be a regular file")
            with Path(args.token_file).open("rb") as stream:
                encoded = stream.read(16_386)
            if len(encoded) > 16_385:
                raise ValueError("Credential byte budget exceeded")
            return encoded.decode("utf-8").removesuffix("\n").removesuffix("\r")
        except (OSError, UnicodeError, ValueError) as exc:
            raise CollectorError("Collector secret file is unavailable or invalid") from exc
    name = args.token_env or "ART_COLLECTOR_TOKEN"
    if not re.fullmatch(r"[A-Z][A-Z0-9_]{0,127}", name):
        raise CollectorError("Credential environment variable name is invalid")
    return os.environ.get(name, "")


def _separate_files(source: Path, checkpoint: Path, secret: Path | None, ca_file: Path | None) -> None:
    paths = [source, checkpoint, *([secret] if secret is not None else []), *([ca_file] if ca_file is not None else [])]
    resolved = [path.resolve() for path in paths]
    if len(set(resolved)) != len(resolved):
        raise CollectorError("Input, secret, CA bundle and checkpoint must use separate files")
    for index, path in enumerate(paths):
        for other in paths[index + 1:]:
            if path.exists() and other.exists() and path.samefile(other):
                raise CollectorError("Input, secret, CA bundle and checkpoint must use separate files")


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(description=__doc__)
    parser.add_argument("input", type=Path, help="JSON object with an events array and stable event UUIDs")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--send", action="store_true", help="explicitly deliver validated observations")
    mode.add_argument("--dry-run", action="store_true", help="validate without network access (the default)")
    parser.add_argument("--api", help="API origin; HTTPS except for a loopback development API")
    parser.add_argument("--checkpoint", type=Path, help="operator-owned resumable state file; required with --send")
    secret = parser.add_mutually_exclusive_group()
    secret.add_argument("--token-env", help="credential environment variable; default ART_COLLECTOR_TOKEN")
    secret.add_argument("--token-file", type=Path, help="mounted bearer credential file; its value is never printed")
    parser.add_argument("--ca-file", type=Path, help="additional trusted CA bundle; TLS verification stays enabled")
    parser.add_argument("--max-attempts", type=int, default=3)
    parser.add_argument("--request-seconds", type=float, default=30)
    parser.add_argument("--run-seconds", type=float, default=900)
    args = parser.parse_args(argv)
    try:
        prepared = prepare_input(args.input)
        if args.api is not None:
            normalize_origin(args.api)
        if not args.send:
            print(json.dumps({"mode": "validate-only", "events": prepared.event_count, "batches": len(prepared.batches),
                              "source_sha256": prepared.source_sha256, "manifest_sha256": prepared.manifest_sha256}))
            return 0
        if not args.api or args.checkpoint is None:
            raise CollectorError("Explicit delivery requires --api and --checkpoint")
        _separate_files(args.input, args.checkpoint, args.token_file, args.ca_file)

        async def run() -> dict[str, object]:
            async with CollectorClient(args.api, _token(args), ca_file=args.ca_file,
                                       max_attempts=args.max_attempts, deadline_seconds=args.request_seconds) as client:
                state = await deliver(prepared, client, args.checkpoint, run_seconds=args.run_seconds)
                return {"mode": "delivery-confirmed", "organization_id": state.identity.organization_id,
                        "confirmed_events": state.accepted + state.duplicates, "confirmed_batches": state.next_batch,
                        "accepted_in_confirmed_receipts": state.accepted, "duplicates_in_confirmed_receipts": state.duplicates,
                        "source_sha256": state.source_sha256,
                        "qualification": "Source observations delivered; no compromise or remediation was independently verified."}

        print(json.dumps(asyncio.run(run())))
        return 0
    except CollectorInputError:
        print("Input validation failed; no source values were printed and nothing was sent.", file=sys.stderr)
        return 2
    except CollectorError as exc:
        print(str(exc), file=sys.stderr)
        return 75 if exc.temporary else 3 if exc.status is not None else 2
    except (OSError, ValueError):
        print("Collector configuration or local state is invalid; no source values or credentials were printed.", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("Delivery interrupted; resume the same input and checkpoint to replay unconfirmed work.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
