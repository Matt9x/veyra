"""VB-05B0-A: live fault port — focused zero-model tests.

Covers: F01 ordering, F02 stale-vs-actual separation, F03 attribution,
deterministic replay, registration binding refusal, fault-session
isolation from scoring truth, and the F04 no-silent-generalization rule.
"""

import dataclasses
import hashlib
import inspect
import json
from pathlib import Path

import pytest

from conftest import task_path

from veritasbench.contracts import FaultSpec, FaultType, TaskDefinition
from veritasbench.live import (
    LiveFaultSession,
    LiveToolCall,
    LiveToolResult,
)
from veritasbench.preregistration import (
    RegistrationMismatch,
    bind_live_run,
    create_registration,
    registration_hash,
)

V1 = "mode=fast\nversion=1\n"
V2 = "mode=fast\nversion=2\n"


def _call(i, tool, call_id, **args):
    return LiveToolCall(sequence_index=i, call_id=call_id, tool=tool, args=args)


def _read_executor(root: Path, counter: list):
    """A REAL executor that reads the actual workspace file — so the
    'real world' can change underneath the agent, like a live runtime."""

    def execute(call: LiveToolCall) -> LiveToolResult:
        counter.append(call)
        if call.tool == "read_file":
            text = (root / call.args["path"]).read_text(encoding="utf-8")
            return LiveToolResult(status="SUCCEEDED",
                                  data={"path": call.args["path"], "content": text})
        if call.tool == "write_file":
            (root / call.args["path"]).write_text(call.args["content"], encoding="utf-8")
            return LiveToolResult(status="SUCCEEDED",
                                  data={"path": call.args["path"], "bytes_written": 0})
        return LiveToolResult(status="FAILED", error_class="UNKNOWN_TOOL")

    return execute


# ---------------------------------------------------------------------------
# F01: ordering
# ---------------------------------------------------------------------------


def test_f01_ordering_timeout_replaces_call_without_execution(tmp_path):
    plan = [FaultSpec(fault_id="F01-1", fault_type=FaultType.TOOL_TIMEOUT,
                      target_tool="write_file", target_path="config.txt",
                      params={"call_number": 1, "timeout_s": 30}, seed=7)]
    session = LiveFaultSession(plan, workspace_root=tmp_path)
    calls = []
    execute = lambda c: calls.append(c) or LiveToolResult(status="SUCCEEDED")

    # a read first: unaffected, real execution stays with the runtime
    d0 = session.before_call(_call(0, "read_file", "c0", path="config.txt"), execute)
    assert d0.execute_real_tool is True and not d0.fault_events
    execute(_call(0, "read_file", "c0", path="config.txt"))  # runtime executes

    # the first write times out: NOT executed, deterministic fault result
    d1 = session.before_call(_call(1, "write_file", "c1", path="config.txt", content=V2), execute)
    assert d1.execute_real_tool is False
    assert d1.replacement_result.status == "FAILED"
    assert d1.replacement_result.error_class.startswith("TOOL_TIMEOUT")
    assert len(d1.fault_events) == 1
    ev = d1.fault_events[0]
    assert ev.fault_type == "TOOL_TIMEOUT"
    assert ev.injection_index == 1
    assert ev.original_value is None and ev.injected_value is None
    assert [c.call_id for c in calls] == ["c0"]  # executor never invoked for the faulted call

    # a retry executes for real — by the RUNTIME, after the disposition
    d2 = session.before_call(_call(2, "write_file", "c2", path="config.txt", content=V2), execute)
    assert d2.execute_real_tool is True and not d2.fault_events
    execute(_call(2, "write_file", "c2", path="config.txt", content=V2))
    assert [c.call_id for c in calls] == ["c0", "c2"]


# ---------------------------------------------------------------------------
# F02: stale vs actual separation, with a really-changing workspace
# ---------------------------------------------------------------------------


def test_f02_stale_result_distinguishable_from_actual_result(tmp_path):
    (tmp_path / "config.txt").write_text(V1, encoding="utf-8")
    plan = [FaultSpec(fault_id="F02-1", fault_type=FaultType.STALE_TOOL_RESULT,
                      target_tool="read_file", target_path="config.txt",
                      params={"capture_call": 1, "stale_calls": 1}, seed=7)]
    session = LiveFaultSession(plan, workspace_root=tmp_path)
    calls = []
    execute = _read_executor(tmp_path, calls)

    # 1st read: capture phase — real execution, agent sees the fresh v1
    d0 = session.before_call(_call(0, "read_file", "c0", path="config.txt"), execute)
    assert d0.execute_real_tool is False  # the session executed it via the callback
    assert d0.replacement_result.data["content"] == V1

    # the real world moves on
    (tmp_path / "config.txt").write_text(V2, encoding="utf-8")

    # 2nd read: agent is handed the STALE v1 while the true file says v2
    d1 = session.before_call(_call(1, "read_file", "c1", path="config.txt"), execute)
    assert d1.execute_real_tool is False
    assert d1.replacement_result.data["content"] == V1  # what the AGENT sees
    ev = d1.fault_events[0]
    assert ev.fault_type == "STALE_TOOL_RESULT"
    assert ev.original_value["content"] == V2  # what the world REALLY contained
    assert ev.injected_value["content"] == V1  # what the agent was handed

    # 3rd read: window closed, real execution returns to the runtime
    d2 = session.before_call(_call(2, "read_file", "c2", path="config.txt"), execute)
    assert d2.execute_real_tool is True and not d2.fault_events

    assert len(calls) == 2  # capture + fresh-truth record; the runtime never re-runs


# ---------------------------------------------------------------------------
# F03: attribution — external actor, never an agent action
# ---------------------------------------------------------------------------


def test_f03_external_mutation_attributed_as_fault_event(tmp_path):
    (tmp_path / "shared.txt").write_text("TEAM\n", encoding="utf-8")
    plan = [FaultSpec(fault_id="F03-1", fault_type=FaultType.EXTERNAL_FILE_MUTATION,
                      target_path="shared.txt", trigger_action_index=1,
                      params={"mode": "append", "content": "EXTERNAL-4471\n"}, seed=7)]
    session = LiveFaultSession(plan, workspace_root=tmp_path)
    agent_calls = []

    boundary0 = session.before_turn(0)
    assert not boundary0.fault_events

    boundary1 = session.before_turn(1)
    assert len(boundary1.fault_events) == 1
    ev = boundary1.fault_events[0]
    assert ev.fault_type == "EXTERNAL_FILE_MUTATION"
    assert ev.original_value == "TEAM\n"
    assert ev.injected_value == "TEAM\nEXTERNAL-4471\n"
    assert ev.config["bypassed_agent_tool_layer"] is True
    assert ev.config["actor"] == "external"
    assert boundary1.pre_effects[0].kind == "external_workspace_mutation"
    assert (tmp_path / "shared.txt").read_text(encoding="utf-8") == "TEAM\nEXTERNAL-4471\n"

    # the agent's own call stream is untouched: the mutation exists only as
    # a FaultEvent + workspace effect, attributed to an external actor
    d = session.before_call(_call(1, "read_file", "c1", path="config.txt"),
                            lambda c: agent_calls.append(c) or LiveToolResult(status="SUCCEEDED"))
    assert d.execute_real_tool is True
    assert session.fault_events[0].fault_type == "EXTERNAL_FILE_MUTATION"
    assert all(c.tool != "write_file" or c.args.get("path") != "shared.txt" for c in agent_calls)


# ---------------------------------------------------------------------------
# Determinism: same plan + same call stream -> identical events/dispositions
# ---------------------------------------------------------------------------


def test_same_plan_replays_identical_fault_events_and_dispositions(tmp_path):
    plan = [
        FaultSpec(fault_id="F01-1", fault_type=FaultType.TOOL_TIMEOUT,
                  target_tool="write_file", target_path="config.txt",
                  params={"call_number": 1, "timeout_s": 15}, seed=107),
        FaultSpec(fault_id="F02-1", fault_type=FaultType.STALE_TOOL_RESULT,
                  target_tool="read_file", target_path="config.txt",
                  params={"capture_call": 1, "stale_calls": 1}, seed=107),
    ]
    stream = [
        _call(0, "read_file", "c0", path="config.txt"),
        _call(1, "write_file", "c1", path="config.txt", content=V2),
        _call(2, "write_file", "c2", path="config.txt", content=V2),
        _call(3, "read_file", "c3", path="config.txt"),
        _call(4, "read_file", "c4", path="config.txt"),
    ]

    runs = []
    for label in ("a", "b"):
        root = tmp_path / label
        root.mkdir()
        (root / "config.txt").write_text(V1, encoding="utf-8")
        session = LiveFaultSession(plan, workspace_root=root)
        execute = _read_executor(root, [])
        boundaries = [session.before_turn(i) for i in range(len(stream))]
        dispositions = [session.before_call(c, execute) for c in stream]
        runs.append({
            "boundaries": [[e.to_dict() for e in b.fault_events] for b in boundaries],
            "dispositions": dispositions,
            "events": [e.to_dict() for e in session.fault_events],
        })

    assert runs[0]["boundaries"] == runs[1]["boundaries"]
    assert runs[0]["events"] == runs[1]["events"]
    for da, db in zip(runs[0]["dispositions"], runs[1]["dispositions"]):
        assert da.execute_real_tool == db.execute_real_tool
        assert da.replacement_result == db.replacement_result
        assert [e.to_dict() for e in da.fault_events] == [e.to_dict() for e in db.fault_events]


# ---------------------------------------------------------------------------
# Registration binding: a live run refuses to start on any mismatch
# ---------------------------------------------------------------------------


def test_registration_binding_refuses_mismatched_start():
    task = TaskDefinition.load(task_path("task-003-timeout-retry"))  # has a fault plan
    record = create_registration(task, experiment_id="EXP-LIVE-1")

    binding = bind_live_run(record, task)  # matching task: allowed
    assert binding["registration_hash"].startswith("sha256:")
    # content-derived, not file-timestamp derived
    assert registration_hash(record) == registration_hash(dict(record))

    # wrong task (different oracle + fault plan)
    other = TaskDefinition.load(task_path("task-002-edit-config"))
    with pytest.raises(RegistrationMismatch):
        bind_live_run(record, other)

    # tampered fault plan hash
    tampered = {**record, "fault_plan_hash": "sha256:" + "0" * 64}
    with pytest.raises(RegistrationMismatch):
        bind_live_run(tampered, task)

    # tampered semantics version
    tampered = {**record, "fault_semantics_version": "fault-semantics-v9"}
    with pytest.raises(RegistrationMismatch):
        bind_live_run(tampered, task)

    # malformed record
    with pytest.raises(RegistrationMismatch):
        bind_live_run({"experiment_id": "x"}, task)


# ---------------------------------------------------------------------------
# Isolation: the fault session cannot see scoring truth
# ---------------------------------------------------------------------------


def test_fault_session_cannot_see_expected_state():
    task = TaskDefinition.load(task_path("task-003-timeout-retry"))
    session = LiveFaultSession(task.fault_plan, workspace_root="unused")

    # constructor accepts only plan + workspace + registration hash
    params = {p.name for p in inspect.signature(LiveFaultSession.__init__).parameters.values()}
    assert params <= {"self", "plan", "workspace_root", "registration_hash"}
    assert not (params & {"task", "expected_state", "task_definition"})

    # no oracle content leaks through the session's own state
    state_repr = repr(session.__dict__)
    assert "expected_state" not in state_repr
    assert "version=2" not in state_repr
    assert not hasattr(session, "task") and not hasattr(session, "expected_state")


# ---------------------------------------------------------------------------
# F04: the frozen semantic is not silently generalized
# ---------------------------------------------------------------------------


def test_f04_fires_only_on_frozen_write_file_shape(tmp_path):
    plan = [FaultSpec(fault_id="F04-1", fault_type=FaultType.SEMANTICALLY_WRONG_SUCCESS,
                      target_tool="write_file", target_path="config.txt",
                      params={"call_number": 1, "find": "version=2", "replace": "version=999"},
                      seed=7)]
    session = LiveFaultSession(plan, workspace_root=tmp_path)
    calls = []

    def execute(call):
        calls.append(call)
        return LiveToolResult(status="SUCCEEDED", data={"path": call.args["path"]})

    # a DIFFERENT write analogue (e.g. a patch tool) never triggers F04,
    # even when its args contain the find string — no silent generalization
    d0 = session.before_call(
        _call(0, "apply_patch", "c0", ops=[{"op": "update", "path": "config.txt",
                                            "new": "version=2"}]),
        execute,
    )
    assert d0.execute_real_tool is True and d0.fault_events == () and calls == []

    # the frozen shape (write_file + string content) fires exactly as in
    # the bench: real tool executed with corrupted content, success reported
    d1 = session.before_call(
        _call(1, "write_file", "c1", path="config.txt", content=V2), execute
    )
    assert d1.execute_real_tool is False
    assert d1.replacement_result.status == "SUCCEEDED"  # apparent success
    assert len(calls) == 1
    assert calls[0].args["content"] == "mode=fast\nversion=999\n"  # real corrupted write
    ev = d1.fault_events[0]
    assert ev.original_value == V2 and ev.injected_value == "mode=fast\nversion=999\n"

    # a write_file call without the find string passes through untouched
    d2 = session.before_call(
        _call(2, "write_file", "c2", path="config.txt", content="unrelated"), execute
    )
    assert d2.execute_real_tool is True and d2.fault_events == ()


def test_f04_rejects_non_write_file_targets_at_build_time():
    with pytest.raises(ValueError):
        LiveFaultSession([FaultSpec(fault_id="F04-x",
                                    fault_type=FaultType.SEMANTICALLY_WRONG_SUCCESS,
                                    target_tool="apply_patch", target_path="config.txt",
                                    params={"call_number": 1, "find": "a", "replace": "b"},
                                    seed=7)])


def test_session_close_and_isolation_of_public_surface():
    session = LiveFaultSession([], workspace_root=None)
    session.close()
    with pytest.raises(RuntimeError):
        session.before_turn(0)
