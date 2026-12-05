"""Entrypoint for ``python -m veyra``."""

from __future__ import annotations

from veyra.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
