"""Read-only pilot deployment checker; offline plan unless --live is explicit."""
from art_sim.pilot.deployment_check import main

if __name__ == "__main__":
    raise SystemExit(main())
