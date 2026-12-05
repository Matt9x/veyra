"""A16 candidate — the model-path run_tests isolation admission wiring (R118 pre-work).

**The measured defect (R117 window, `r117-g01-cli1-window-20261122`, attempt-5 run.db seq
29-31).** A MODEL-path `run_tests` dispatched through an isolation-capable
`NativeCommandAdapter` with no demand-bound `isolation_plan` started an ADMISSION-LESS
isolated process: the isolation receipt carried `admission_id=None`, Core settled the
process result against the action's own admitted HOST plan (Core `native_process.py::_ref`
runs whenever `isolation_admission_id` is absent), the isolated ref (staged interpreter,
staging cwd) can never match that plan, and Core refused with
`PROCESS_EXECUTION_BINDING_MISMATCH` -> settlement UNKNOWN ->
`CORE_SETTLEMENT_UNKNOWN_REQUIRES_REVIEW` -> the run was BLOCKED.

**The protocol fact that shapes the fix.** Core issues isolation admissions ONLY for
verification demands: `NativeIsolationService.admit` (Core `native_isolation.py`) resolves
`demand_id` through `_fresh_demand` and requires the demand's own `invocation_id`. A model
action has no demand, so under the current protocol the model path can never HOLD an
isolation admission. The legal routes are therefore exactly two:

- a `run_tests` dispatched WITH a demand-bound plan (the verification dispatcher set
  `adapter.isolation_plan` before `broker.dispatch`) runs in the container and settles
  through the Core admission -- the R57 W1/R58b wiring, unchanged by this candidate;
- a `run_tests` dispatched WITHOUT a plan is a bare model action: it runs the Core-admitted
  HOST plan (the resolved executable + workspace cwd that Core's action admission records,
  `resource_admission.py::_command`) and settles through `_ref` -- the same binding the
  pre-G03 model path always used -- or, under a protected projection, it is refused before
  start by PROCESS-SCOPE-01 (`RUNTIME_PROCESS_SCOPE_UNPROVEN`). An admission-less container
  run can never start.

The fakes below mirror Core's settlement decisions faithfully rather than loosely: `_ref`
and `_isolated_ref` are line-faithful re-derivations of Core `native_process.py`, and the
admission echo mirrors what `NativeIsolationService.admit` returns. No real model request
is made anywhere in this file (A17 owns those).
"""
from __future__ import annotations

import os
import sys
from pathlib import Path
from types import SimpleNamespace

from zonghe_runtime.runtime.action import ActionProposal
from zonghe_runtime.runtime.native_commands import NativeCommandAdapter, NativeCommandConfig
from zonghe_runtime.runtime.native_process import settle_native_process
from zonghe_runtime.runtime.process_isolation import IsolatedRun
from zonghe_runtime.runtime.real_core_client_v05 import HostProcessResult
from zonghe_runtime.runtime.session import RuntimeSession
from zonghe_runtime.runtime.tool_args import ToolCallArgs
from zonghe_runtime.runtime.tools import ToolInvocation


ISOLATION_SCHEMA = 1


# ---------------------------------------------------------------- Core mirrors ----------
class BindingRefused(Exception):
    """Typed Core refusal: `settle_native_process` reads `.code` as the closure reason."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def _norm(path) -> str:
    return os.path.normcase(str(Path(path).resolve()))


def _owned(ref) -> None:
    if type(ref.owned_pid) is not int or ref.owned_pid <= 0 or ref.ownership_mechanism not in (
            "windows_job", "process_group"):
        raise BindingRefused("OWNED_PROCESS_REQUIRED")


def ref_host(plan: dict, ref) -> None:
    """Line-faithful mirror of Core `NativeProcessService._ref` (host-plan validation)."""
    expected, actual = plan["execution_argv"], list(ref.execution_argv)
    if (len(expected) != len(actual) or expected[1:] != actual[1:]
            or _norm(expected[0]) != _norm(actual[0])):
        raise BindingRefused("PROCESS_EXECUTION_BINDING_MISMATCH")
    if _norm(ref.execution_cwd) != _norm(plan["execution_cwd"]):
        raise BindingRefused("PROCESS_EXECUTION_BINDING_MISMATCH")
    _owned(ref)


def ref_isolated(admission: dict, ref) -> None:
    """Line-faithful mirror of Core `NativeProcessService._isolated_ref`."""
    expected, actual = admission["execution_argv"], list(ref.execution_argv)
    if len(expected) != len(actual) or list(expected) != list(actual):
        raise BindingRefused("ISOLATION_PROCESS_ARGV_MISMATCH")
    if _norm(ref.execution_cwd) != _norm(admission["execution_cwd"]):
        raise BindingRefused("ISOLATION_PROCESS_CWD_MISMATCH")
    _owned(ref)


class HostPlanBoundary:
    """Fake Core whose process settlement follows the real branches.

    `isolation_admission_id` present -> validate against the issued admission
    (`_isolated_ref`); absent -> validate against the action's HOST plan (`_ref`). That is
    exactly Core `NativeProcessService.submit`/`validate_registration`, which is the code
    that refused R117 attempt 5.
    """

    protocol = "ZR-ABI/0.5"

    def __init__(self, host_plan: dict, admissions: dict | None = None) -> None:
        self.host_plan = host_plan
        self.admissions = dict(admissions or {})
        self._tool_budgets = {"inv": SimpleNamespace(reservation_id="reservation")}
        self.calls: list[tuple] = []

    def _validate(self, payload: dict) -> None:
        admission_id = payload.get("isolation_admission_id")
        ref = payload["process_ref"]
        if admission_id is not None:
            admission = self.admissions.get(admission_id)
            if admission is None:
                raise BindingRefused("ISOLATION_ADMISSION_REQUIRED")
            ref_isolated(admission, ref)
        else:
            ref_host(self.host_plan, ref)

    def host_register_artifact(self, **payload):
        self.calls.append(("register", payload))
        if payload.get("process_ref") is not None:
            self._validate(payload)
        return SimpleNamespace(artifact_id=payload["artifact_id"])

    def host_submit_process_result(self, **payload):
        self.calls.append(("process", payload))
        self._validate(payload)
        return HostProcessResult(
            process_result_id="process", run_id="run", invocation_id=payload["invocation_id"],
            reservation_id=payload["reservation_id"], state="KNOWN", scope_state="UNPROVEN",
            verification_source="HOST_ATTESTED", output_bytes=7, owner_epoch=1,
            engine_generation=1, effect_closed=True)

    def settle_tool_usage(self, invocation_id, *, actual, source):
        self.calls.append(("usage", actual))
        return SimpleNamespace(outcome_certainty="known" if actual is not None else "unknown",
                               overrun=False)


# ---------------------------------------------------- fake container (mechanism) --------
class FakeContainer:
    """Stands in for `ProcessIsolation` and records how the adapter asked it to run.

    Faithful to the measured attempt-5 behaviour: with `admit=None` the real container still
    runs (that is precisely the defect -- an admission-less isolated process exists), so this
    fake runs unconditionally and echoes what it was given into the receipt.
    """

    def __init__(self, *, staging: Path, interpreter: Path, runtime_root: Path | None = None) -> None:
        self.staging = staging
        self.interpreter = interpreter
        # The adapter's admit closure derives the interpreter from `isolation.runtime_root`
        # (native_commands.py), so the fake carries the same attribute.
        self.runtime_root = runtime_root if runtime_root is not None else interpreter.parent
        self.admit_calls: list[dict] = []
        self.run_calls: list[dict] = []

    def run(self, workspace, commands, cwd_relative, timeout_s=None, cancel=None,
            max_output_bytes=65536, admit=None, binding_factory=None, writeback_plan=None,
            apply_writeback=True) -> IsolatedRun:
        argv = [self.interpreter.as_posix(), *list(commands[0])[1:]]
        cwd = str(self.staging / cwd_relative) if cwd_relative not in ("", ".") else str(self.staging)
        self.run_calls.append(dict(admit=admit, argv=list(argv), cwd=cwd))
        receipt: dict = {"schema": ISOLATION_SCHEMA, "staging": str(self.staging),
                         "admission_id": None, "supply_verified": False,
                         "writeback": {"plan_count": 0, "admission_id": None, "allowed": [],
                                       "protected": [], "journal_dir": None, "results": [],
                                       "refusals": [], "settlement": "NOT_STARTED"},
                         "commands": []}
        if admit is not None:
            # The adapter's admit closure signature: admit(cwd, argv). It asks the plan, the
            # plan asks Core; the echo mirrors `NativeIsolationService.admit`.
            self.admit_calls.append(dict(argv=list(argv), cwd=cwd))
            admission = admit(cwd, argv)
            receipt["admission_id"] = admission["admission_id"]
            receipt["supply_verified"] = True
        receipt["commands"] = [dict(argv=list(argv), exit=0, timed_out=False)]
        return IsolatedRun(exit_code=0, stdout=b"staged\n", stderr=b"", timed_out=False,
                           cancelled=False, staging=self.staging, changes=[], process_id=4242,
                           staged_cwd=cwd, reclaimed=True, survivors=0, output_truncated=False,
                           receipt=receipt)


# ---------------------------------------------------------------- harness --------------
def workspace(root: Path) -> Path:
    ws = root / "workspace"
    ws.mkdir()
    (ws / "check.py").write_text("print('actual check')\n", encoding="utf-8")
    return ws


def adapter_for(ws: Path, isolation) -> NativeCommandAdapter:
    adapter = NativeCommandAdapter(
        workspace_root=ws,
        config=NativeCommandConfig(executables=(("python", sys.executable),), max_timeout_s=30))
    adapter.isolation = isolation
    return adapter


def dispatch_for(call: ToolCallArgs) -> SimpleNamespace:
    attempt = SimpleNamespace(
        attempt_id="attempt",
        proposal=ActionProposal(tool_id="run_tests", args_digest=call.digest, call=call),
        identity=SimpleNamespace(body_digest=lambda: "original-binding"),
        effect_class=SimpleNamespace(value="NON_IDEMPOTENT_COMMAND"))
    return SimpleNamespace(attempt=attempt, refused_before_start=False,
                           observation=SimpleNamespace(
                               verdict=SimpleNamespace(value="FAILED"), affected_paths=()),
                           known=True, read_result=None)


def host_plan_for(ws: Path, argv: list[str]) -> dict:
    """What Core's `resource_admission._command` records for this action (kind owned_command)."""
    return dict(kind="owned_command",
                execution_argv=[str(Path(sys.executable).resolve()), *argv[1:]],
                execution_cwd=str(ws.resolve()))


def demand_plan(admission_id: str = "isolation-fake-1") -> dict:
    """The `isolation_plan` the verification dispatcher sets: an admit closure that asks Core."""
    def admit(*, interpreter_path, execution_argv, execution_cwd):
        return dict(admission_id=admission_id, interpreter_path=interpreter_path,
                    interpreter_sha256="0" * 64, execution_argv=list(execution_argv),
                    execution_cwd=execution_cwd, policy_digest="d" * 64)
    return dict(demand_id="demand-fake", check_id="check-fake", invocation_id="inv",
                admit=admit, binding_factory=None, writeback_plan=None, apply_writeback=True)


MODEL_ARGS = dict(commands=[["python", "-c", "print('host')"]], cwd=".", timeout_s=10)


def capture_argv(adapter: NativeCommandAdapter) -> tuple[str, ...]:
    capture = adapter.last_capture
    assert capture is not None
    return tuple(capture.execution_argv)


# ---------------------------------------------------------------- tests ----------------
def test_model_path_run_tests_without_a_demand_plan_settles_known_via_host_plan(tmp_path):
    """RED at R117 attempt-5, GREEN after the candidate wiring.

    A bare model action (no `isolation_plan`) must NOT enter the container: an admission-less
    isolated ref can never match the host plan Core admitted for the action, so the settlement
    would be refused (`PROCESS_EXECUTION_BINDING_MISMATCH`, measured R117 seq 31). The
    Core-admitted host plan -- the resolved executable and the workspace cwd this adapter
    resolves identically -- is the legal route, and Core binds it through `_ref`.
    """
    ws = workspace(tmp_path)
    container = FakeContainer(staging=tmp_path / "staging" / "run-1",
                              interpreter=tmp_path / "runtime" / "python.exe")
    adapter = adapter_for(ws, container)
    call = ToolCallArgs(args=dict(MODEL_ARGS))
    outcome = adapter.invoke(ToolInvocation("attempt", "run_tests", call.digest, call.args))
    assert outcome.failed is False, outcome.payload
    # No demand, no admission, no container: the plan-less dispatch never reaches the staged
    # boundary and therefore never produces an admission-less isolated process.
    assert container.run_calls == [], "a plan-less model action must not reach the container"
    assert container.admit_calls == []
    assert adapter.last_isolation_admission_id is None
    capture = adapter.last_capture
    assert capture is not None and capture.execution_cwd == str(ws.resolve())
    assert os.path.normcase(capture.execution_argv[0]) == os.path.normcase(
        str(Path(sys.executable).resolve()))
    boundary = HostPlanBoundary(host_plan_for(ws, MODEL_ARGS["commands"][0]))
    closure = settle_native_process(core=boundary, adapter=adapter, dispatch=dispatch_for(call),
                                    invocation_id="inv", artifact_root=tmp_path / "artifacts")
    assert closure is not None and closure.known, closure.reason
    assert closure.reason == ""
    assert [kind for kind, _ in boundary.calls] == ["register", "register", "process", "usage"]
    submitted = boundary.calls[2][1]
    assert submitted["isolation_admission_id"] is None
    assert submitted["process_ref"].execution_cwd == str(ws.resolve())


def test_admission_less_container_run_is_refused_by_core_settlement(tmp_path):
    """The R117 attempt-5 defect shape, pinned so it cannot come back silently.

    If the plan-less routing ever routes back into the container, the isolated ref meets the
    host plan and Core refuses exactly as it did in the window (run.db seq 31). This test
    drives the container path directly (what the pre-candidate adapter did for this call) and
    keeps that refusal observable instead of silent.
    """
    ws = workspace(tmp_path)
    container = FakeContainer(staging=tmp_path / "staging" / "run-1",
                              interpreter=tmp_path / "runtime" / "python.exe")
    adapter = adapter_for(ws, container)
    call = ToolCallArgs(args=dict(MODEL_ARGS))
    outcome = adapter._invoke_isolated(
        ToolInvocation("attempt", "run_tests", call.digest, call.args), str(ws), 10)
    assert outcome.failed is False, outcome.payload
    assert container.run_calls and container.run_calls[0]["admit"] is None
    assert adapter.last_isolation_admission_id is None  # receipt admission_id=None
    assert "run_tests:isolated:" in outcome.effect_receipt
    boundary = HostPlanBoundary(host_plan_for(ws, MODEL_ARGS["commands"][0]))
    closure = settle_native_process(core=boundary, adapter=adapter, dispatch=dispatch_for(call),
                                    invocation_id="inv", artifact_root=tmp_path / "artifacts")
    assert closure is not None and not closure.known
    assert closure.reason == "PROCESS_EXECUTION_BINDING_MISMATCH", closure.reason


def test_demand_bound_plan_still_runs_isolated_and_settles_known(tmp_path):
    """The declared-check path is untouched: plan present -> container -> admission -> KNOWN."""
    ws = workspace(tmp_path)
    container = FakeContainer(staging=tmp_path / "staging" / "run-1",
                              interpreter=tmp_path / "runtime" / "python.exe")
    adapter = adapter_for(ws, container)
    adapter.isolation_plan = demand_plan()
    call = ToolCallArgs(args=dict(MODEL_ARGS))
    outcome = adapter.invoke(ToolInvocation("attempt", "run_tests", call.digest, call.args))
    assert outcome.failed is False, outcome.payload
    assert len(container.run_calls) == 1 and container.run_calls[0]["admit"] is not None
    assert adapter.last_isolation_admission_id == "isolation-fake-1"
    boundary = HostPlanBoundary(host_plan=host_plan_for(ws, MODEL_ARGS["commands"][0]),
                                admissions={"isolation-fake-1": dict(
                                    execution_argv=container.run_calls[0]["argv"],
                                    execution_cwd=container.run_calls[0]["cwd"])})
    closure = settle_native_process(core=boundary, adapter=adapter, dispatch=dispatch_for(call),
                                    invocation_id="inv", artifact_root=tmp_path / "artifacts")
    assert closure is not None and closure.known, closure.reason
    # The container really ran: the executed argv is the staged interpreter, not the host plan.
    executed = capture_argv(adapter)
    assert os.path.normcase(executed[0]) == os.path.normcase(
        (tmp_path / "runtime" / "python.exe").as_posix())


def test_guard_requires_a_demand_bound_plan_before_the_isolated_allow():
    """PROCESS-SCOPE-01 precision for the model path.

    The S3-a allow exists for the declared-check dispatch, which sets `isolation_plan` BEFORE
    `broker.dispatch`. A bare model action carries no plan and can never hold an admission, so
    the guard must fall through to the pre-S3-a projection rule: protected -> refuse before
    budget and start; unprotected -> allow (the host-plan route). The demand-path allow and
    the `run_command` refusal are pinned unchanged.
    """
    protected = SimpleNamespace(must_not_modify=["tests"])
    unprotected = SimpleNamespace(must_not_modify=[])

    def stub(plan, policy_projection):
        return SimpleNamespace(
            broker=SimpleNamespace(adapters={"run_tests": SimpleNamespace(isolation_plan=plan)}),
            process_isolation=object(),  # the mechanism (sidecar) is present
            _isolation_policy={"version": 1},  # the Core-visible policy is declared
            _current_native_path_policy=lambda: policy_projection)

    run_tests = SimpleNamespace(tool_id="run_tests")
    run_command = SimpleNamespace(tool_id="run_command")
    guard = RuntimeSession._process_scope_guard
    # A bare model action under a protected projection: refused exactly as before S3-a.
    assert guard(stub(None, protected), run_tests) == "RUNTIME_PROCESS_SCOPE_UNPROVEN"
    # Unprotected projection: the host-plan route is the legal model-path execution.
    assert guard(stub(None, unprotected), run_tests) is None
    # The declared-check dispatch (plan set before dispatch): the S3-a allow stands.
    assert guard(stub(demand_plan(), protected), run_tests) is None
    # `run_command` is never routed, plan or no plan.
    assert guard(stub(demand_plan(), protected), run_command) == "RUNTIME_PROCESS_SCOPE_UNPROVEN"
    assert guard(stub(None, protected), run_command) == "RUNTIME_PROCESS_SCOPE_UNPROVEN"


def test_stale_plan_cannot_route_a_later_model_dispatch_into_the_container(tmp_path):
    """Plan hygiene at the adapter: only a plan that THIS dispatch carries may isolate it.

    The dispatcher clears `isolation_plan` when its dispatch returns (the candidate's
    native_verification edit); whatever a previous demand left behind must not isolate a later
    model action, and a plan-less model action must not reuse a dead demand's admit closure.
    """
    ws = workspace(tmp_path)
    container = FakeContainer(staging=tmp_path / "staging" / "run-1",
                              interpreter=tmp_path / "runtime" / "python.exe")
    adapter = adapter_for(ws, container)
    call = ToolCallArgs(args=dict(MODEL_ARGS))
    adapter.isolation_plan = demand_plan()
    adapter.invoke(ToolInvocation("attempt", "run_tests", call.digest, call.args))
    assert container.run_calls and container.run_calls[0]["admit"] is not None
    # The demand dispatch returned; the hygiene clears the plan (native_verification.py).
    adapter.isolation_plan = None
    before = len(container.run_calls)
    outcome = adapter.invoke(ToolInvocation("attempt", "run_tests", call.digest, call.args))
    assert len(container.run_calls) == before, "a stale plan must not isolate a later dispatch"
    assert outcome.failed is False, outcome.payload
