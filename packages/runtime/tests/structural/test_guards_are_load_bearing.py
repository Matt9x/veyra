"""Runs the deliberate-removal probe as a pytest test.

The probe is a subprocess because it mutates module-level guards; running it in-process would
poison the other tests. This wrapper simply asserts it exits 0.
"""

from __future__ import annotations

import pathlib
import subprocess
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
PROBE = REPO_ROOT / "tests" / "structural" / "_guard_probe.py"


def test_every_guard_is_red_on_removal() -> None:
    proc = subprocess.run(
        [sys.executable, str(PROBE)],
        capture_output=True,
        text=True, encoding="utf-8", errors="replace",
        cwd=str(REPO_ROOT),
    )
    assert proc.returncode == 0, (
        "a guard is decorative — it still passes with its guard removed.\n"
        f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
    )
    assert "ALL GUARDS LOAD-BEARING" in proc.stdout

    # And the probe must actually have probed something.
    assert proc.stdout.count("RED_ON_REMOVAL=yes") >= 4
