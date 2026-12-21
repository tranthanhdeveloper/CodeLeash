"""Allow running via `python3 -m local_dev_mcp`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
