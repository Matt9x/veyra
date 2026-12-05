"""Component tests; Core authority is exercised separately by real peer tests."""
from types import SimpleNamespace
import sys
from pathlib import Path

from zonghe_runtime.runtime.action import ActionProposal
from zonghe_runtime.runtime.native_commands import NativeCommandAdapter, NativeCommandConfig
from zonghe_runtime.runtime.native_process import settle_native_process
from zonghe_runtime.runtime.artifacts import ArtifactStore
from zonghe_runtime.runtime.loop import RuntimeLoop
from zonghe_runtime.runtime.real_core_client_v05 import HostProcessResult
from zonghe_runtime.runtime.tool_args import ToolCallArgs
from zonghe_runtime.runtime.tools import ToolInvocation


class FactBoundary:
    protocol = "ZR-ABI/0.5"
    def __init__(self, state="KNOWN"):
        self._tool_budgets = {"inv": SimpleNamespace(reservation_id="reservation")}
        self.state = state
        self.calls = []
    def host_register_artifact(self, **payload):
        self.calls.append(("register", payload))
        return SimpleNamespace(artifact_id=payload["artifact_id"])
    def host_submit_process_result(self, **payload):
        self.calls.append(("process", payload))
        return HostProcessResult(process_result_id="process", run_id="run", invocation_id="inv", reservation_id="reservation",
            state=self.state, scope_state="UNPROVEN", verification_source="HOST_ATTESTED", output_bytes=7,
            owner_epoch=1, engine_generation=1, effect_closed=self.state == "KNOWN")
    def settle_tool_usage(self, invocation_id, *, actual, source):
        self.calls.append(("usage", actual))
        return SimpleNamespace(outcome_certainty="known" if actual is not None else "unknown", overrun=False)


def executed(root, *, tool="run_command", max_output=65536):
    call = ToolCallArgs(args=dict(argv=["python", "-I", "-c", "import os,sys;os.write(1,b'\\xff\\r\\n');os.write(2,b'bad\\x00');sys.exit(1)"], cwd=".", timeout_s=5))
    adapter = NativeCommandAdapter(workspace_root=root, config=NativeCommandConfig(executables=(("python", sys.executable),), max_output_bytes=max_output))
    adapter.invoke(ToolInvocation("attempt", "run_command", call.digest, call.args))
    attempt = SimpleNamespace(attempt_id="attempt", proposal=ActionProposal(tool_id=tool, args_digest=call.digest, call=call),
        identity=SimpleNamespace(body_digest=lambda: "original-binding"), effect_class=SimpleNamespace(value="NON_IDEMPOTENT_COMMAND"))
    observation = SimpleNamespace(verdict=SimpleNamespace(value="FAILED"), affected_paths=())
    dispatch = SimpleNamespace(attempt=attempt, refused_before_start=False, observation=observation, known=True, read_result=None)
    return adapter, dispatch


def test_original_nonzero_bytes_registered_before_usage_and_scope_stays_unproven(tmp_path):
    adapter, dispatch = executed(tmp_path)
    core = FactBoundary()
    closure = settle_native_process(core=core, adapter=adapter, dispatch=dispatch, invocation_id="inv", artifact_root=tmp_path / "artifacts")
    assert closure.known and closure.result.scope_state == "UNPROVEN"
    assert [kind for kind, _ in core.calls] == ["register", "register", "process", "usage"]
    payload = core.calls[2][1]
    assert payload["status"] == "FAILED" and payload["exit_code"] == 1
    assert payload["args_digest"] == dispatch.attempt.proposal.args_digest and payload["binding_digest"] == "original-binding"
    assert payload["actual_args"] == dispatch.attempt.proposal.call.args
    assert payload["process_ref"].execution_argv[0] == str(Path(sys.executable).resolve())
    assert core.calls[-1][1].output_bytes == 7
    assert len(list((tmp_path / "artifacts" / "raw").glob("*.raw.meta.json"))) == 2


def test_core_unknown_or_partial_capture_never_receives_known_usage(tmp_path):
    adapter, dispatch = executed(tmp_path, max_output=2)
    core = FactBoundary("UNKNOWN")
    closure = settle_native_process(core=core, adapter=adapter, dispatch=dispatch, invocation_id="inv", artifact_root=tmp_path / "artifacts")
    assert not closure.known and core.calls[-1] == ("usage", None)
    assert core.calls[2][1]["capture_complete"] is False


def test_core_known_usage_overrun_does_not_change_process_certainty(tmp_path):
    adapter,dispatch=executed(tmp_path)
    core=FactBoundary()
    def measured(invocation_id,*,actual=None,**kwargs):
        core.calls.append(("usage",actual))
        return SimpleNamespace(outcome_certainty="known",overrun=True)
    core.settle_tool_usage=measured
    closure=settle_native_process(core=core,adapter=adapter,dispatch=dispatch,
        invocation_id="inv",artifact_root=tmp_path/"artifacts")
    assert closure.known and closure.reason=="MEASURED_BUDGET_OVERRUN"
    assert closure.result.scope_state=="UNPROVEN" and core.calls[-1][1].tool_calls==1


def test_sdk_and_wrong_attempt_cannot_reuse_command_capture(tmp_path):
    adapter, sdk = executed(tmp_path, tool="run_code")
    core = FactBoundary()
    assert settle_native_process(core=core, adapter=adapter, dispatch=sdk, invocation_id="inv", artifact_root=tmp_path / "artifacts") is None
    _, other = executed(tmp_path)
    other.attempt.attempt_id = "different-attempt"
    assert settle_native_process(core=core, adapter=adapter, dispatch=other, invocation_id="inv", artifact_root=tmp_path / "artifacts") is None
    assert core.calls == []


def test_loop_submits_process_fact_before_generic_unknown_settlement(tmp_path):
    adapter, dispatch = executed(tmp_path)
    core = FactBoundary()
    def generic(*_args, **_kwargs):
        raise AssertionError("generic UNKNOWN would irreversibly settle this process budget")
    core.settle_effect = generic
    loop = RuntimeLoop.__new__(RuntimeLoop)
    loop.core = core
    loop.broker = SimpleNamespace(adapters={"run_command": adapter}, budget_core=core)
    loop.artifacts = ArtifactStore(root=tmp_path / "artifacts")
    records = []
    log = SimpleNamespace(append=lambda **record: records.append(record))
    loop._settle_to_core(dispatch, invocation_id="inv", epoch=1, log=log, wall_time=1)
    assert loop._last_core_process_known and loop._last_core_settlement_known
    assert len(records) == 1 and "UNPROVEN" in records[0]["detail"]
