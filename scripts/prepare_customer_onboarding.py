"""Prepare private operator billing files; offline plan unless --output-dir is explicit."""

from art_sim.billing.onboarding import main

if __name__ == "__main__":
    raise SystemExit(main())
