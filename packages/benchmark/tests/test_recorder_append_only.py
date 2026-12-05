"""Gate F: the recorder journal is append-only and preserves complete event order."""

from veritasbench.contracts import RunArtifact, ScoreReport, frozen_mapping
from veritasbench.recorder import RecorderError, RunRecorder


def _artifact(run_id: str) -> RunArtifact:
    return RunArtifact(
        run_id=run_id,
        task_id="task-x",
        adapter="scripted",
        seed=1,
        faults=(),
        terminal_state="agent_stopped",
        claimed_done=True,
        oracle_success=True,
        wall_time_s=0.1,
        tool_calls=0,
        failure_classification="success",
        metrics=frozen_mapping({}),
        score_details=frozen_mapping({}),
        final_workspace=frozen_mapping({}),
        artifact_paths=frozen_mapping({}),
    )


def test_events_are_append_only_and_order_preserved(tmp_path):
    rec = RunRecorder(tmp_path, "run-1")
    rec.record("agent_action", {"index": 0, "tool": "read_file"})
    rec.record("tool_result", {"index": 0, "ok": True})
    rec.close()

    # Re-open the same run: appending continues, nothing is truncated.
    rec2 = RunRecorder(tmp_path, "run-1")
    rec2.record("fault_injected", {"fault": {"fault_id": "F01"}})
    rec2.close()

    events = RunRecorder.read_events(tmp_path / "run-1" / "events.jsonl")
    assert [e["seq"] for e in events] == [1, 2, 3]
    assert [e["event_type"] for e in events] == [
        "agent_action",
        "tool_result",
        "fault_injected",
    ]
    assert events[1]["payload"] == {"index": 0, "ok": True}  # early lines untouched


def test_result_json_is_written_exactly_once(tmp_path):
    rec = RunRecorder(tmp_path, "run-1")
    path = rec.write_result(_artifact("run-1"))
    try:
        rec.write_result(_artifact("run-1"))
        raise AssertionError("second write_result must fail")
    except RecorderError:
        pass
    finally:
        rec.close()
    assert path.exists()
