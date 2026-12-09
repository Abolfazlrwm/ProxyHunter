"""ProxyHunter command line entry point.

Usage::

    python main.py collect | test | publish | run | stats | sources | check URI | serve | init-db | prune
"""

from proxyhunter.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
