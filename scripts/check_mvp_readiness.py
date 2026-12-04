"""Offline, non-mutating MVP preflight. Run with the project installed or PYTHONPATH=src."""

from art_sim.platform.preflight import main

if __name__ == "__main__":
    raise SystemExit(main())
