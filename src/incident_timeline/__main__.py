"""Allow ``python -m incident_timeline``."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
