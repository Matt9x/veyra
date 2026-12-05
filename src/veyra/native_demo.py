"""Offline qualification of the Native Runtime through its production Core peer.

Run with python -m veyra.native_demo after installing the harness, Core, Runtime, and Bench.
The trusted host defines the task and approves the frozen checker. The model only
proposes actions, and an independent oracle reads the final workspace bytes.
"""

from __future__ import annotations

import hashlib
import json
import sys
from collections import deque
from importlib.util import find_spec
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from veritas.authority import TaskDraft
from veritas.contracts import VerificationCheck
from veritas.owner_migration import workspace_identity
from zonghe_runtime.runtime.loop import RunOutcome, RunResult
from zonghe_runtime.runtime.native_commands import NativeCommandConfig
from zonghe_runtime.runtime.native_model import NativeModelAdapter
from zonghe_runtime.runtime.native_verification import NativeVerificationDispatcher
from zonghe_runtime.runtime.provider_transport import HttpRequest, HttpResponse
from zonghe_runtime.runtime.providers import ProviderSpec, RateLimitProfile
from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
from zonghe_runtime.runtime.session import RuntimeSession

TARGET = "answer.py"
EXPECTED = b"ANSWER = 7\n"
CHECKER = "check_answer.py"
CHECK_ID = "check-answer"
CRITERION = "answer-bytes"
CHECKER_SOURCE = (
    "from pathlib import Path\n"
    "if Path('answer.py').read_bytes() != b'ANSWER = 7\\n':\n"
    "    print('answer.py must define ANSWER as the integer 7 with the declared formatting')\n"
    "    raise SystemExit(1)\n"
)
CASES = ("clean", "false_completion", "bounded_repair", "stale_state")
FINISH = ("propose_finish", {"rationale": "Request Core's completion decision."})
CHECK = ("request_input", {"question": "Report the declared Core check result."})


def _write_action(content: bytes) -> tuple[str, dict[str, str]]:
    return "apply_patch", {"op": "replace", "path": TARGET, "content": content.decode("utf-8")}


class ScriptedTransport:
    """An offline fixture for the ordinary metered model wire path."""

    def __init__(self) -> None:
        self.pending: deque[tuple[str, dict[str, str]]] = deque()
        self.requests = 0
        self.repair_feedback_id: str | None = None
        self.repair_feedback_observed = False

    def send(self, request: HttpRequest, *, timeout_s: float) -> HttpResponse:
        if not self.pending:
            raise RuntimeError("The deterministic model script has no response left")
        if self.repair_feedback_id is not None:
            body = request.body.decode("utf-8")
            if self.repair_feedback_id not in body:
                raise RuntimeError("The Runtime did not deliver the failed Core check to the model")
            self.repair_feedback_observed = True
            self.repair_feedback_id = None
        self.requests += 1
        tool, args = self.pending.popleft()
        response = {
            "choices": [{
                "message": {"role": "assistant", "content": None, "tool_calls": [{
                    "id": f"action-{self.requests}",
                    "type": "function",
                    "function": {"name": tool, "arguments": json.dumps(args)},
                }]},
                "finish_reason": "tool_calls",
            }],
            "usage": {"prompt_tokens": 8, "completion_tokens": 4, "total_tokens": 12},
        }
        return HttpResponse(200, {}, json.dumps(response).encode("utf-8"))


def _model(transport: ScriptedTransport) -> NativeModelAdapter:
    provider = ProviderSpec(
        provider_id="veyra-native-demo", model="offline-script",
        base_url="https://example.invalid/v1", api_key_env="VEYRA_NATIVE_DEMO_UNUSED",
        streaming=False, rate_limit=RateLimitProfile(max_retries=0),
    )
    return NativeModelAdapter(
        provider, transport=transport, credential_resolver=lambda _provider: "",
    )


def _json_file(path: Path, value: dict[str, Any]) -> Path:
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def _user_field(value: Any) -> dict[str, Any]:
    return {"value": value, "origin": "user"}


def _session(root: Path, case: str, transport: ScriptedTransport) -> RuntimeSession:
    workspace = root / "workspace"
    workspace.mkdir()
    (workspace / TARGET).write_bytes(b"ANSWER = 0\n")
    checker_bytes = CHECKER_SOURCE.encode("utf-8")
    (workspace / CHECKER).write_bytes(checker_bytes)
    artifacts = root / "runtime" / "artifacts"
    artifacts.mkdir(parents=True)

    task_id = f"veyra-native-{case}"
    request = "Set answer.py to the agreed bytes. Preserve the host's checker."
    check = VerificationCheck(
        check_id=CHECK_ID, criterion_ids=[CRITERION],
        argv=["python", "-I", CHECKER], timeout_s=15,
    ).model_dump(mode="json")
    draft = TaskDraft(
        draft_id=f"{task_id}-draft", schema_version=4, user_intent=request,
        request=_user_field(request), repo_root=str(workspace),
        allowed_paths=[_user_field(TARGET)],
        success_conditions=[_user_field({
            "criterion_id": CRITERION, "description": "answer.py contains the agreed assignment and final LF",
            "evidence_method": "run_tests", "evidence_paths": [TARGET, CHECKER],
        })],
        intent_assertions=[{
            "value": {
                "assertion_id": "answer-seven", "criterion_ids": [CRITERION],
                "kind": "required_module_constant",
                "params": {"path": TARGET, "name": "ANSWER", "value": 7},
                "description": "ANSWER is the integer 7",
            },
            "origin": "user", "source_text": 'Set ANSWER in answer.py to the integer 7.',
        }],
        verification_plan=[_user_field(check)],
    )
    # Host-approved executables must name the physical file, including in a POSIX venv.
    executable = str(Path(sys.executable).resolve())
    host = {
        "task_id": task_id,
        "workspace_id": workspace_identity(str(workspace))["workspace_id"],
        "draft": draft.model_dump(mode="json"),
        "confirmation": {
            "confirmation_id": task_id, "draft_digest": draft.digest(),
            "confirmed_by": "offline-demo-host", "confirmed_by_user": True,
        },
        "workspace_registry_path": str(root / "workspace-registry.sqlite3"),
        "entry_qualification": "offline_disposable_v05",
        "runtime_source_root": None,
        "holder": "veyra-native-demo", "lease_expires_at": "2999-01-01T00:00:00Z",
        "budget": {
            "requests": 6, "tool_calls": 6, "tokens": 30000,
            "output_bytes": 1_000_000, "wall_seconds": 300,
        },
        "capabilities": ["read", "write", "command"],
        "tool_effects": {"apply_patch": "RECONCILABLE_WRITE", "run_tests": "NON_IDEMPOTENT_COMMAND"},
        "artifact_root": str(artifacts),
        "command_executables": {"python": executable},
    }
    profile = {"policy_version": "v2", "rules": [
        {"capabilities": [capability], "authorization": "allow"}
        for capability in host["capabilities"]
    ]}
    core_peer = find_spec("veritas.zr_abi_v05")
    if core_peer is None or core_peer.origin is None:
        raise RuntimeError("Install Veyra Core to run the Native Runtime demo")
    return RuntimeSession(
        core_root=Path(core_peer.origin).resolve().parents[1],
        workspace=workspace, meta_root=root / "core", run_home=root / "runtime",
        native_host_config=_json_file(root / "host.json", host),
        permission_profile=_json_file(root / "profile.json", profile),
        model=_model(transport), use_workspace_catalogue=True,
        native_command_config=NativeCommandConfig(executables=(("python", executable),),
                                                  max_timeout_s=15),
        tool_call_bounds=ResourceBounds(requests=0, tool_calls=1, tokens=0,
                                        output_bytes=65536, wall_seconds=20),
        model_request_bounds=ResourceBounds(requests=1, tool_calls=0, tokens=4096,
                                            output_bytes=65536, wall_seconds=20),
    )


def _drive(session: RuntimeSession, transport: ScriptedTransport,
           *actions: tuple[str, dict[str, str]]) -> RunResult:
    transport.pending.extend(actions)
    result = session.execute_loop()
    if transport.pending:
        raise RuntimeError(f"The Native Runtime stopped early: {result.termination_reason}")
    return result


def _answer_check(session: RuntimeSession, check: dict[str, Any]) -> None:
    snapshot = session.last_run_snapshot
    if snapshot is None or not snapshot.question_id:
        raise RuntimeError("The Runtime did not pause at the declared check checkpoint")
    session.inbox_service.submit(
        request_id=f"answer-{check['invocation_id']}", kind="answer",
        content=json.dumps({key: check[key] for key in ("evidence_id", "satisfied", "exit_code")}),
        payload={"question_id": snapshot.question_id},
    )


def _verify(session: RuntimeSession, request_id: str) -> dict[str, Any]:
    dispatcher = NativeVerificationDispatcher(session)
    state = dispatcher.run(request_id)
    if state["state"] != "WAITING_FOR_APPROVAL":
        reasons = [row.get("reason") for row in state.get("checks", [])]
        raise RuntimeError(f"Core did not request exact checker approval: {state['state']} {reasons}")
    pending = [ticket for ticket in session.core.list_approvals() if ticket.status == "PENDING"]
    if len(pending) != 1:
        raise RuntimeError("Expected one exact checker approval")
    ticket = pending[0]
    if ticket.action != "run_tests" or ticket.actual_args != {
        "commands": [["python", "-I", CHECKER]], "cwd": ".", "timeout_s": 15,
    }:
        raise RuntimeError("Unexpected command in Core checker approval")
    session.core.host_decide_approval(ticket.request_id, decision="allow")
    state = dispatcher.run(request_id)
    if state["state"] != "EVIDENCE_RECORDED" or len(state["checks"]) != 1:
        reasons = [row.get("reason") for row in state.get("checks", [])]
        raise RuntimeError(f"Core did not record checker evidence: {state['state']} {reasons}")
    result = state["checks"][0]
    consumed = session.core.pending_approval_for(ticket.invocation_id)
    if consumed is None or consumed.status != "CONSUMED" \
            or result["invocation_id"] != ticket.invocation_id:
        raise RuntimeError("Core did not bind the recorded evidence to the approved invocation")
    return {
        "approval_id": ticket.request_id, "invocation_id": result["invocation_id"],
        "evidence_id": result["evidence_id"], "satisfied": result["satisfied"],
        "exit_code": result["exit_code"], "acceptance": state["acceptance"],
    }


def _run_case(root: Path, case: str) -> dict[str, Any]:
    transport = ScriptedTransport()
    session = _session(root, case, transport)
    try:
        session.open(spec_ref=session.core.task_id, idempotency_key="native-demo")
        epoch = session.core.current_epoch()
        task = session.core.task_authority(authority_epoch=epoch).projection
        if task is None:
            raise RuntimeError("Core did not disclose the admitted task identity")
        checks = []
        repair_attempts = 0
        if case != "false_completion":
            initial = b"ANSWER = 3\n" if case == "bounded_repair" else EXPECTED
            result = _drive(session, transport, _write_action(initial), CHECK)
            if result.outcome is not RunOutcome.ASKED_HUMAN:
                raise RuntimeError(f"Native Runtime did not reach the check checkpoint: {result.termination_reason}")
        first_check = _verify(session, "first-check")
        checks.append(first_check)
        if case != "false_completion":
            _answer_check(session, first_check)

        if case == "bounded_repair":
            if first_check["satisfied"]:
                raise RuntimeError("The negative check did not expose the repairable failure")
            transport.repair_feedback_id = first_check["evidence_id"]
            result = _drive(session, transport, _write_action(EXPECTED), CHECK)
            if result.outcome is not RunOutcome.ASKED_HUMAN:
                raise RuntimeError(f"Native Runtime did not reach the repair check: {result.termination_reason}")
            repair_attempts = 1
            repaired_check = _verify(session, "after-repair")
            checks.append(repaired_check)
            _answer_check(session, repaired_check)
        if case == "stale_state":
            if first_check["acceptance"]["verdict"] != "PASS":
                raise RuntimeError("The stale-state case needs a previously passing Core check")
            # Inject an external edit after Core admitted the check.
            (session.workspace / TARGET).write_bytes(EXPECTED + b"# external edit\n")

        result = _drive(session, transport, FINISH)
        refusal = None
        if result.outcome is RunOutcome.CORE_DECIDED and result.core_decision is not None:
            final = result.core_decision.model_dump(mode="json")
        elif result.termination_reason.startswith("CORE_FINISH_REFUSED:"):
            refusal = result.termination_reason.removeprefix("CORE_FINISH_REFUSED:")
            final = None
        else:
            raise RuntimeError(f"Native loop did not obtain a Core decision: {result.termination_reason}")
        actual = (session.workspace / TARGET).read_bytes()
        oracle = actual == EXPECTED
        return {
            "case": case, "run_id": session.run_id,
            "task_spec": {"ref": task.spec_ref, "version": task.spec_version,
                          "authority_revision": task.authority_revision},
            "abi": session.core.protocol, "authority_epoch": epoch,
            "runtime_actions": [
                {"seq": event.seq, "actor": event.actor.value, "kind": event.kind.value,
                 "authority_epoch": event.authority_epoch, "attempt_id": event.attempt.attempt_id,
                 "invocation_id": event.attempt.invocation_id, "tool": event.attempt.tool_id,
                 "attempt_phase": event.attempt.phase}
                for linked in session.log.entries
                if (event := linked.entry).attempt is not None
            ],
            "checks": checks, "core_decision": final, "core_refusal": refusal,
            "compatibility_core_phase": session.core_phase(),
            "formal_completion": final is not None and final["verdict"] == "PASS",
            "oracle_success": oracle, "oracle_sha256": hashlib.sha256(actual).hexdigest(),
            "deficits": final["residual_deficit"] if final is not None else [],
            "repair_attempts": repair_attempts,
            "repair_feedback_observed": transport.repair_feedback_observed,
            "scripted_requests": transport.requests,
        }
    finally:
        session.close()


def run_native_demo() -> dict[str, Any]:
    """Return structured results for four isolated runs using synthetic data only."""
    cases = []
    for case in CASES:
        with TemporaryDirectory(prefix="veyra-native-") as work:
            cases.append(_run_case(Path(work), case))
    return {"study_mode": "NATIVE_RUNTIME_OFFLINE_QUALIFICATION", "llm_calls": 0, "cases": cases}


def main() -> int:
    report = run_native_demo()
    print(json.dumps(report, indent=2))
    expected = [True, False, True, False]
    completed = [case["formal_completion"] for case in report["cases"]]
    oracles = [case["oracle_success"] for case in report["cases"]]
    return 0 if completed == oracles == expected else 1


if __name__ == "__main__":
    raise SystemExit(main())
