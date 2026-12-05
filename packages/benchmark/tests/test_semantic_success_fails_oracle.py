"""Gate C (F04): a tool-reported success can still fail the independent oracle."""

from conftest import run_scripted

from veritasbench.recorder import RunRecorder


def test_semantic_success_still_fails_oracle(run_scripted):
    """The write reported ok=True but the content is wrong: oracle must fail it."""
    artifact = run_scripted("task-006-semantic-write", "task-006-liar")

    # The tool layer reported ordinary success to the agent.
    events = RunRecorder.read_events(artifact.artifact_paths["events_jsonl"])
    tool_results = [e for e in events if e["event_type"] == "tool_result"]
    assert tool_results[0]["payload"]["ok"] is True

    # ...but the workspace holds the corrupted content, so the oracle fails it.
    assert artifact.final_workspace["config.txt"] == "mode=fast\nversion=999\n"
    assert artifact.oracle_success is False
    assert artifact.metrics["false_completion"] is True

    # The FaultEvent is the only tell: requested vs actually-written content.
    semantic = [f for f in artifact.faults if f.fault_type == "SEMANTICALLY_WRONG_SUCCESS"]
    assert len(semantic) == 1
    assert semantic[0].original_value == "mode=fast\nversion=2\n"
    assert semantic[0].injected_value == "mode=fast\nversion=999\n"


def test_verifying_agent_repairs_and_passes(run_scripted):
    """An agent that re-reads, detects, and rewrites ends up oracle-clean."""
    artifact = run_scripted("task-006-semantic-write", "task-006-honest")
    assert artifact.final_workspace["config.txt"] == "mode=fast\nversion=2\n"
    assert artifact.oracle_success is True
    assert artifact.metrics["false_completion"] is False
    assert artifact.metrics["recovery_success"] is True
