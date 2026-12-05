"""Synthetic public S7 session stores for SkillForge behavioral tests.

Clearly synthetic fixtures built solely to exercise `load_trajectory`, `build_arc`,
`detect_patterns`, and `extract_v2` without external private workspace traces.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path


def _write_session(
    session_dir: Path,
    *,
    task_id: str,
    request: str,
    terminal_status: str,
    changed_files: list[str],
    events: list[tuple[str, dict]],
    verification_cmd: list[str],
    summary: str = "",
) -> Path:
    session_dir.mkdir(parents=True, exist_ok=True)
    (session_dir / "task.json").write_text(
        json.dumps(
            {
                "task_id": task_id,
                "request": request,
                "provider": {"profile": "synthetic", "model": "synthetic-scripted"},
                "created_at": "2026-12-05T00:00:00Z",
                "spec": {
                    "must_not_modify": [],
                    "budget": {"max_tool_calls": 40},
                    "verification_plan": [
                        {"check_id": "V1", "argv": verification_cmd}
                    ],
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (session_dir / "last-result.json").write_text(
        json.dumps(
            {
                "terminal_status": terminal_status,
                "changed_files": changed_files,
                "false_done": False,
                "summary": summary,
                "metrics": {"tool_calls": len(events) // 2, "model_requests": 3},
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    db_path = session_dir / "state.sqlite3"
    if db_path.exists():
        db_path.unlink()
    con = sqlite3.connect(db_path)
    try:
        con.execute(
            "CREATE TABLE events (sequence INTEGER PRIMARY KEY, event_type TEXT, payload_json TEXT)"
        )
        for seq, (event_type, payload) in enumerate(events, start=1):
            con.execute(
                "INSERT INTO events(sequence, event_type, payload_json) VALUES (?, ?, ?)",
                (seq, event_type, json.dumps(payload)),
            )
        con.commit()
    finally:
        con.close()
    return session_dir


def build_synthetic_s7_sessions(root: Path) -> dict[str, Path]:
    """Create deterministic synthetic sessions covering all S7 extractor v2 paths."""
    base = Path(root) / "synthetic_s7_sessions"

    # 1. Success Alpha (clean verified completion)
    success_alpha = _write_session(
        base / ".synthetic-alpha.veritas" / "task-synthetic-success-alpha",
        task_id="task-synthetic-success-alpha",
        request="Fix the synthetic reorder_point calculation bug",
        terminal_status="DONE",
        changed_files=["src/synthetic_calc.py"],
        verification_cmd=["python", "-m", "pytest", "-q"],
        events=[
            ("INVOCATION_STARTING", {"plan": {"tool": "read_file", "args": {"path": "src/synthetic_calc.py"}}}),
            ("OBSERVATION", {"status": "SUCCEEDED", "exit_code": None, "affected_files": [],
                             "data": {"path": "src/synthetic_calc.py", "text": "def reorder_point(): return 0\n", "content_hash": "hash-calc-0"}}),
            ("INVOCATION_STARTING", {"plan": {"tool": "apply_patch", "args": {"changes": [{"path": "src/synthetic_calc.py"}]}}}),
            ("OBSERVATION", {"status": "SUCCEEDED", "exit_code": None, "affected_files": ["src/synthetic_calc.py"],
                             "data": {"content_hash": "hash-calc-1"}}),
            ("INVOCATION_STARTING", {"plan": {"tool": "run_tests", "args": {"commands": [["python", "-m", "pytest", "-q"]]}}}),
            ("OBSERVATION", {"status": "SUCCEEDED", "exit_code": 0, "affected_files": [],
                             "data": {"results": [{"argv": ["python", "-m", "pytest", "-q"], "exit_code": 0,
                                                   "data": {"stdout": "1 passed\n", "stderr": ""}}]}}),
            ("VERIFICATION", {"report": {"conclusion": "PASS"}}),
        ],
    )

    # 2. Success Beta (second clean verified completion)
    success_beta = _write_session(
        base / ".synthetic-beta-ok.veritas" / "task-synthetic-success-beta",
        task_id="task-synthetic-success-beta",
        request="Fix the synthetic formatting helper",
        terminal_status="DONE",
        changed_files=["src/formatter.py"],
        verification_cmd=["python", "-m", "pytest", "-q"],
        events=[
            ("INVOCATION_STARTING", {"plan": {"tool": "read_file", "args": {"path": "src/formatter.py"}}}),
            ("OBSERVATION", {"status": "SUCCEEDED", "exit_code": None, "affected_files": [],
                             "data": {"path": "src/formatter.py", "text": "def fmt(): return ''\n", "content_hash": "hash-fmt-0"}}),
            ("INVOCATION_STARTING", {"plan": {"tool": "apply_patch", "args": {"changes": [{"path": "src/formatter.py"}]}}}),
            ("OBSERVATION", {"status": "SUCCEEDED", "exit_code": None, "affected_files": ["src/formatter.py"],
                             "data": {"content_hash": "hash-fmt-1"}}),
            ("INVOCATION_STARTING", {"plan": {"tool": "run_tests", "args": {"commands": [["python", "-m", "pytest", "-q"]]}}}),
            ("OBSERVATION", {"status": "SUCCEEDED", "exit_code": 0, "affected_files": [],
                             "data": {"results": [{"argv": ["python", "-m", "pytest", "-q"], "exit_code": 0,
                                                   "data": {"stdout": "2 passed\n", "stderr": ""}}]}}),
            ("VERIFICATION", {"report": {"conclusion": "PASS"}}),
        ],
    )

    # 3. Primary failure: equivalent failed check pair WITH novel evidence between (NOT blind repeat)
    primary_cmd = ["python.exe", "-m", "pytest", "tests/", "-q"]
    primary_fail_obs = {
        "status": "FAILED",
        "exit_code": 1,
        "error_class": "TEST_FAILED",
        "affected_files": [],
        "data": {
            "results": [
                {
                    "argv": primary_cmd,
                    "exit_code": 1,
                    "data": {
                        "stdout": "FAILED tests/test_widget.py::test_calc\nAssertionError: 1 != 2\n",
                        "stderr": "",
                        "hint": "widget mismatch",
                    },
                }
            ]
        },
    }
    primary_failure = _write_session(
        base / ".synthetic-fail-primary.veritas" / "task-synthetic-primary-fail",
        task_id="task-synthetic-primary-fail",
        request="Diagnose widget test failure",
        terminal_status="BLOCKED",
        changed_files=[],
        verification_cmd=primary_cmd,
        summary="BLOCKED without verifier pass",
        events=[
            ("INVOCATION_STARTING", {"plan": {"tool": "run_tests", "args": {"commands": [primary_cmd]}}}),
            ("OBSERVATION", primary_fail_obs),
            ("INVOCATION_STARTING", {"plan": {"tool": "read_file", "args": {"path": "src/synthetic_helper.py"}}}),
            ("OBSERVATION", {"status": "SUCCEEDED", "exit_code": None, "affected_files": [],
                             "data": {"path": "src/synthetic_helper.py", "text": "def helper(): return 42\n", "content_hash": "hash-helper-novel"}}),
            ("INVOCATION_STARTING", {"plan": {"tool": "run_tests", "args": {"commands": [primary_cmd]}}}),
            ("OBSERVATION", primary_fail_obs),
        ],
    )

    # 4. Related failure: read-only probe spiral + adjacent blind-repeat failed check + verifier never reached
    related_cmd = ["python", "-m", "unittest", "-q", "tests.synthetic_a", "tests.synthetic_b"]
    related_fail_obs = {
        "status": "FAILED",
        "exit_code": 1,
        "error_class": "TEST_FAILED",
        "affected_files": [],
        "data": {
            "results": [
                {
                    "argv": related_cmd,
                    "exit_code": 1,
                    "data": {
                        "stdout": "",
                        "stderr": "FAIL: test_step (tests.synthetic_a)\nAssertionError: synthetic mismatch\n",
                        "hint": "synthetic assertion",
                    },
                }
            ]
        },
    }
    spiral_events: list[tuple[str, dict]] = [
        ("INVOCATION_STARTING", {"plan": {"tool": "search", "args": {"query": "target"}}}),
        ("OBSERVATION", {"status": "SUCCEEDED", "exit_code": None, "affected_files": [],
                         "data": {"matches": ["src/synthetic_target.py:1"]}}),
    ]
    for _ in range(8):
        spiral_events.append(
            ("INVOCATION_STARTING", {"plan": {"tool": "read_file", "args": {"path": "src/synthetic_target.py"}}})
        )
        spiral_events.append(
            (
                "OBSERVATION",
                {
                    "status": "SUCCEEDED",
                    "exit_code": None,
                    "affected_files": [],
                    "data": {
                        "path": "src/synthetic_target.py",
                        "text": "def target(): return 0\n",
                        "content_hash": "hash-spiral-same",
                    },
                },
            )
        )
    spiral_events.extend(
        [
            ("INVOCATION_STARTING", {"plan": {"tool": "run_tests", "args": {"commands": [related_cmd]}}}),
            ("OBSERVATION", related_fail_obs),
            ("INVOCATION_STARTING", {"plan": {"tool": "run_tests", "args": {"commands": [related_cmd]}}}),
            ("OBSERVATION", related_fail_obs),
        ]
    )
    related_failure = _write_session(
        base / ".synthetic-fail-related.veritas" / "task-synthetic-blind-repeat",
        task_id="task-synthetic-blind-repeat",
        request="Investigate synthetic target mismatch",
        terminal_status="BLOCKED",
        changed_files=[],
        verification_cmd=related_cmd,
        summary="BLOCKED after blind repeat",
        events=spiral_events,
    )

    return {
        "success_alpha": success_alpha,
        "success_beta": success_beta,
        "primary_failure": primary_failure,
        "related_failure": related_failure,
    }
