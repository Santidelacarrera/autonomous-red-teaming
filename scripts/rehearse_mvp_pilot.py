"""Launch only a fresh isolated local MVP acceptance rehearsal, never a customer DSN."""
from art_sim.pilot.rehearsal import main

if __name__ == "__main__":
    raise SystemExit(main())
