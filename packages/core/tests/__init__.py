"""Test package bootstrap.

`src/` must be importable for every invocation style, not just the ones that
remember to set it. Without this, `python -m unittest discover -s tests -t .`
silently degrades: the modules that import `veritas` fail at import time, unittest
reports them as errors, and the run still looks like it "finished" -- on 2026-09-11
that meant 191 tests collected and 5 modules never executed, against 217 when
`PYTHONPATH=src` was set.

A test suite whose coverage depends on how it was launched is not a test suite.
This bootstrap is deliberately tiny and has no imports of its own.
"""

import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
for _entry in (_ROOT / "src", _ROOT / "scripts", _ROOT):
    _path = str(_entry)
    if _entry.is_dir() and _path not in sys.path:
        sys.path.insert(0, _path)
