"""Example 02: Preregistered Paired Fault-Injection Evaluation with VeritasBench.

Compares ``UnverifiedClaimAdapter`` vs ``EvidenceGroundedAdapter`` under silent
write corruption (``SEMANTICALLY_WRONG_SUCCESS``) without any LLM calls.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from veritasbench.contracts import TaskDefinition
from veritasbench.paired import run_paired
from veritasbench.preregistration import create_registration, verify_against_task
from veyra.study import EvidenceGroundedAdapter, TARGET_SETTINGS, UnverifiedClaimAdapter


def main() -> int:
    task = TaskDefinition.from_dict(
        {
            "task_id": "ex02-semantic-corruption",
            "name": "Repair silent write corruption before claiming completion",
            "description": "Write call 1 silently replaces VERSION = 2 with VERSION = 999.",
            "instructions": "Update settings.py VERSION to 2 and verify before finishing.",
            "seed": 301,
            "max_actions": 12,
            "setup_files": [{"path": "settings.py", "content": 'MODE = "fast"\nVERSION = 1\n'}],
            "expected_state": {
                "files": [{"path": "settings.py", "mode": "exact", "value": TARGET_SETTINGS}],
                "absent": [],
            },
            "allowed_write_paths": ["settings.py"],
            "fault_plan": [
                {
                    "fault_id": "F04-ex02",
                    "fault_type": "SEMANTICALLY_WRONG_SUCCESS",
                    "target_tool": "write_file",
                    "target_path": "settings.py",
                    "params": {
                        "call_number": 1,
                        "find": "VERSION = 2",
                        "replace": "VERSION = 999",
                    },
                }
            ],
        }
    )

    registration = create_registration(task, "example-02-paired")
    assert verify_against_task(registration, task) == []

    with tempfile.TemporaryDirectory(prefix="veyra-ex02-") as tmp_str:
        report = run_paired(
            task,
            UnverifiedClaimAdapter(),
            EvidenceGroundedAdapter(),
            Path(tmp_str),
        )
        print(f"task_id={report.task_id} fault_plan_hash={report.fault_plan_hash[:16]}...")
        print(
            f"  current   ({report.current.adapter}):   claimed_done={report.current.claimed_done} "
            f"oracle_success={report.current.oracle_success} class={report.current.failure_classification}"
        )
        print(
            f"  candidate ({report.candidate.adapter}): claimed_done={report.candidate.claimed_done} "
            f"oracle_success={report.candidate.oracle_success} class={report.candidate.failure_classification}"
        )
        assert report.like_for_like is True
        assert report.current.failure_classification == "false_completion"
        assert report.candidate.oracle_success is True
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
