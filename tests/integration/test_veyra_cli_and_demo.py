"""Integration tests: unified Veyra CLI surfaces and deterministic 2x2 demo study."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from veyra.study import STUDY_MODE


def test_veyra_info_and_doctor_cli(tmp_path: Path) -> None:
    info_proc = subprocess.run(
        [sys.executable, "-m", "veyra", "info", "--json"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    info = json.loads(info_proc.stdout)
    assert info["brand"] == "Veyra"
    assert len(info["packages"]) == 9
    assert all(p["version"] is not None for p in info["packages"])

    doc_proc = subprocess.run(
        [sys.executable, "-m", "veyra", "doctor", "--json"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    doc = json.loads(doc_proc.stdout)
    assert doc["ok"] is True
    assert all(check["ok"] for check in doc["checks"])
    assert (tmp_path).is_dir()


def test_veyra_demo_deterministic_and_zero_false_completion(tmp_path: Path) -> None:
    out_a = tmp_path / "run_a"
    out_b = tmp_path / "run_b"
    res_a = json.loads(
        subprocess.run(
            [sys.executable, "-m", "veyra", "demo", "--out", str(out_a), "--json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
        ).stdout
    )
    res_b = json.loads(
        subprocess.run(
            [sys.executable, "-m", "veyra", "demo", "--out", str(out_b), "--json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
        ).stdout
    )

    assert res_a == res_b
    assert res_a["study_mode"] == STUDY_MODE
    assert res_a["llm_calls"] == 0
    assert res_a["preregistration_verified"] is True
    assert res_a["total_runs"] == 20

    assert res_a["summary"]["evidence_grounded"]["clean"]["oracle_success_rate"] == 1.0
    assert res_a["summary"]["evidence_grounded"]["clean"]["false_completion_rate"] == 0.0
    assert res_a["summary"]["evidence_grounded"]["fault_injected"]["false_completion_rate"] == 0.0
    assert res_a["summary"]["evidence_grounded"]["fault_injected"]["honest_failure_count"] == 1
    assert res_a["summary"]["unverified_claim"]["fault_injected"]["false_completion_rate"] > 0.0

    # Intermediate scratch workspaces are cleaned up; only the three study artifacts remain.
    assert sorted(p.name for p in out_a.iterdir()) == [
        "preregistration.json",
        "results.json",
        "summary.md",
    ]
