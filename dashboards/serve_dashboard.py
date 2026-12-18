"""Backward-compatible entry point. Prefer: ``suscheck dashboard``."""

from suscheck.dashboard.server import main

if __name__ == "__main__":
    main()
