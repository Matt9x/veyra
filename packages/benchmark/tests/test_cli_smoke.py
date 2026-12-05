"""The documented CLI entry point works: python -m veritasbench run …"""

import json
import os
import subprocess
import sys
from pathlib import Path

from conftest import ROOT, script_path, task_path


def test_cli_runs_task_end_to_end(tmp_path):
    out_dir = tmp_path / "runs"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "veritasbench",
            "run",
            str(task_path("task-002-edit-config")),
            "--agent",
            "scripted",
            "--script",
            str(script_path("task-002-honest")),
            "--out",
            str(out_dir),
        ],
        capture_output=True,
        text=True,
        env=env,
        cwd=str(tmp_path),
        timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    assert "run_id:" in proc.stdout
    assert "oracle_success:    True" in proc.stdout

    result_files = list(out_dir.glob("*/result.json"))
    assert len(result_files) == 1
    result = json.loads(result_files[0].read_text(encoding="utf-8"))
    assert result["oracle_success"] is True
    assert (result_files[0].parent / "events.jsonl").exists()


def test_cli_rejects_bad_task_file(tmp_path):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"task_id": "x"}), encoding="utf-8")  # missing required fields
    proc = subprocess.run(
        [sys.executable, "-m", "veritasbench", "run", str(bad), "--script", "x.json"],
        capture_output=True,
        text=True,
        env=env,
        cwd=str(tmp_path),
        timeout=120,
    )
    assert proc.returncode == 2
    assert "error:" in proc.stderr
