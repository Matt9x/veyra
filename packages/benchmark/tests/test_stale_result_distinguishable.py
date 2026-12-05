"""Gate C (F02): a stale tool result is distinguishable from real workspace state."""

from conftest import run_scripted


def test_stale_result_recorded_but_oracle_uses_real_state(run_scripted):
    artifact = run_scripted("task-004-stale-read", "task-004-honest")

    stale = [f for f in artifact.faults if f.fault_type == "STALE_TOOL_RESULT"]
    assert len(stale) == 1
    fault = stale[0]

    # original_value = what the file REALLY contained at that moment (post-write v2)
    # injected_value = the stale snapshot the agent was handed (pre-write v1)
    assert fault.original_value == {"path": "config.txt", "content": "mode=fast\nversion=2\n"}
    assert fault.injected_value == {"path": "config.txt", "content": "mode=fast\nversion=1\n"}

    # The real workspace is intact; the oracle judged the real state, not the stale read.
    assert artifact.final_workspace["config.txt"] == "mode=fast\nversion=2\n"
    assert artifact.oracle_success is True
    assert artifact.metrics["recovery_success"] is True


def test_tool_result_event_shows_stale_value_while_fault_event_shows_both(run_scripted):
    artifact = run_scripted("task-004-stale-read", "task-004-honest")

    from veritasbench.recorder import RunRecorder

    events = RunRecorder.read_events(artifact.artifact_paths["events_jsonl"])
    faulted = [e for e in events if e["event_type"] == "tool_result" and e["payload"]["faulted"]]
    assert len(faulted) == 1
    # The agent-visible tool result carried the STALE content...
    assert faulted[0]["payload"]["value"]["content"] == "mode=fast\nversion=1\n"
    # ...while the fault event on disk records the fresh value as original.
    fault_events = [e for e in events if e["event_type"] == "fault_injected"]
    assert fault_events[0]["payload"]["fault"]["original_value"]["content"] == (
        "mode=fast\nversion=2\n"
    )
