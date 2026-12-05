"""Layer 8 -- fresh-process determinism.

Identity must be identical across fresh interpreters. The probe is launched as a real subprocess
with a varied `PYTHONHASHSEED`, so hash randomization and dict ordering are genuinely exercised
rather than assumed absent.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
PROBE = REPO_ROOT / "tools" / "determinism_probe.py"
FRESH_PROCESS_RUNS = 12


def _run(seed: str) -> dict:
    """Run the probe in a fresh interpreter under a fixed hash seed.

    Both directions are pinned to UTF-8: the probe prints a workspace path that may contain
    non-ASCII characters (it derives a namespace from this repository path), and the host default
    console codec is GBK. Without this the subprocess reader raises a decode error that has nothing
    to do with determinism.
    """
    import os

    env = dict(os.environ)
    env["PYTHONHASHSEED"] = seed
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUTF8"] = "1"
    completed = subprocess.run(
        [sys.executable, str(PROBE)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="strict",
        env=env,
        cwd=str(REPO_ROOT),
        check=True,
    )
    return json.loads(completed.stdout.strip().splitlines()[-1])


@pytest.fixture(scope="module")
def runs() -> list[dict]:
    """The required fresh-process runs, each with a different hash seed."""
    seeds = ["0", "1", "2", "42", "12345", "99991"] + [str(1000 + i) for i in range(6)]
    return [_run(seed) for seed in seeds[:FRESH_PROCESS_RUNS]]


def test_at_least_ten_fresh_processes_were_run(runs: list[dict]) -> None:
    assert len(runs) >= 10


def test_canonical_bytes_identical_across_processes(runs: list[dict]) -> None:
    assert len({r["canonical_bytes"] for r in runs}) == 1


def test_request_digest_identical_across_processes(runs: list[dict]) -> None:
    assert len({r["request_digest"] for r in runs}) == 1


def test_key_material_identical_across_processes(runs: list[dict]) -> None:
    assert len({json.dumps(r["key"], sort_keys=True) for r in runs}) == 1


def test_hash_seed_actually_varied(runs: list[dict]) -> None:
    """Discrimination control: if every run shared one seed, the test above proves little."""
    assert len({r["hash_seed"] for r in runs}) > 1, "PYTHONHASHSEED was not varied across runs"


def test_hash_randomization_is_not_in_the_identity() -> None:
    """Two processes with maximally different seeds must agree."""
    first = _run("0")
    second = _run("4294967295")
    assert first["canonical_bytes"] == second["canonical_bytes"]
    assert first["request_digest"] == second["request_digest"]
