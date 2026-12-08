"""Preview mapped ECS authentication events; never delivers them over the network."""
from art_sim.automation.ecs import main

if __name__ == "__main__":
    raise SystemExit(main())
