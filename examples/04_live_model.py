"""Run one bounded file task through the Native Runtime and a separate Core peer."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit, urlunsplit

from veritas.authority import TaskDraft
from veritas.contracts import VerificationCheck
from veritas.owner_migration import workspace_identity
from zonghe_runtime.runtime.loop import RunOutcome
from zonghe_runtime.runtime.native_commands import NativeCommandConfig
from zonghe_runtime.runtime.native_model import NativeModelAdapter
from zonghe_runtime.runtime.native_verification import NativeVerificationDispatcher
from zonghe_runtime.runtime.provider_transport import (
    CancellableTransport,
    HttpRequest,
    HttpResponse,
)
from zonghe_runtime.runtime.providers import ProviderFailure, ProviderSpec, RateLimitProfile
from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
from zonghe_runtime.runtime.scheduler import SchedulerConfig
from zonghe_runtime.runtime.session import RuntimeSession
from zonghe_runtime.runtime.tools import ToolRegistry

from veyra.paths import resolve_core_root

TASK_ID = "veyra-live-file-example"
TARGET = "answer.py"
EXPECTED = b"ANSWER = 7\n"
CHECKER = "verify_answer.py"
CHECK_ARGV = ["python", "-I", CHECKER]
CHECK_SECONDS = 5
REQUEST_SECONDS = 12
MAX_REQUESTS = 4
MAX_TOOL_CALLS = 4
MAX_OUTPUT_TOKENS = 256
MAX_WALL_SECONDS = 75
MAX_INPUT_BYTES = 16_384
MAX_BODY_BYTES = 16_384
# Budget for one token per serialized input byte, plus output and provider framing.
RESERVED_TOKENS_PER_REQUEST = MAX_INPUT_BYTES + MAX_OUTPUT_TOKENS + 2048
CONTROLS = ("request_input", "propose_finish")
NOT_MEASURED = "LIVE_PROVIDER_NOT_MEASURED"
WORKER_MODULE = "__veyra_live_example_worker__"
CHECKER_BYTES = (
    b"from pathlib import Path\n"
    b"raise SystemExit(0 if Path('answer.py').read_bytes() == b'ANSWER = 7\\n' else 1)\n"
)


class OfflineChatCompletions:
    """Respond at the production Chat Completions transport boundary, without HTTP."""

    def __init__(self) -> None:
        self.actions = iter((
            ("apply_patch", {"op": "replace", "path": TARGET, "content": EXPECTED.decode()}),
            ("request_input", {"question": "Please run the declared check."}),
            ("propose_finish", {"rationale": "The declared check has been run."}),
        ))

    def send(self, request: HttpRequest, *, timeout_s: float) -> HttpResponse:
        body = json.loads(request.body)
        tools = {tool["function"]["name"] for tool in body["tools"]}
        if (
            request.url != "https://example.invalid/v1/chat/completions"
            or "Authorization" in request.headers
            or body["model"] != "offline-fixture"
            or body["stream"]
            or body["max_completion_tokens"] != MAX_OUTPUT_TOKENS
            or tools != {"apply_patch", *CONTROLS}
            or not 0 < timeout_s <= REQUEST_SECONDS
        ):
            raise RuntimeError("OFFLINE_WIRE_CONTRACT_MISMATCH")
        name, arguments = next(self.actions)
        response = {
            "choices": [{
                "message": {"role": "assistant", "content": None, "tool_calls": [{
                    "id": f"fixture-{name}", "type": "function",
                    "function": {"name": name, "arguments": json.dumps(arguments)},
                }]},
                "finish_reason": "tool_calls",
            }],
            "usage": {"prompt_tokens": 8, "completion_tokens": 4, "total_tokens": 12},
        }
        return HttpResponse(200, {}, json.dumps(response).encode())


def _session(root: Path, model: NativeModelAdapter) -> RuntimeSession:
    workspace = root / "workspace"
    workspace.mkdir()
    (workspace / TARGET).write_bytes(b"ANSWER = 0\n")
    (workspace / CHECKER).write_bytes(CHECKER_BYTES)
    artifact_root = root / "runtime" / "artifacts"
    artifact_root.mkdir(parents=True)
    user_intent = (
        "Using apply_patch with op=replace, set answer.py to exactly 'ANSWER = 7' and a single "
        "trailing LF. Use request_input once to ask the host to run the declared verifier. "
        "After receiving its result, call propose_finish so Core can decide completion."
    )
    check = VerificationCheck(
        check_id="answer-bytes", criterion_ids=["exact-answer"], argv=CHECK_ARGV,
        timeout_s=CHECK_SECONDS,
    )
    draft = TaskDraft(
        draft_id=f"{TASK_ID}-draft", schema_version=4, user_intent=user_intent,
        request={"value": user_intent, "origin": "user"}, repo_root=str(workspace),
        allowed_paths=[{"value": TARGET, "origin": "user"}],
        success_conditions=[{"origin": "user", "value": {
            "criterion_id": "exact-answer", "description": "answer.py contains the exact bytes",
            "evidence_method": "run_tests", "evidence_paths": [TARGET, CHECKER],
        }}],
        intent_assertions=[{
            "origin": "user", "source_text": "Set ANSWER in answer.py to the integer 7.",
            "value": {
                "assertion_id": "answer-seven", "criterion_ids": ["exact-answer"],
                "kind": "required_module_constant",
                "params": {"path": TARGET, "name": "ANSWER", "value": 7},
                "description": "ANSWER is the integer 7",
            },
        }],
        verification_plan=[{"value": check.model_dump(mode="json"), "origin": "user"}],
    )
    python = str(Path(sys.executable).resolve())
    host = {
        "task_id": TASK_ID,
        "workspace_id": workspace_identity(str(workspace))["workspace_id"],
        "draft": draft.model_dump(mode="json"),
        "confirmation": {
            "confirmation_id": TASK_ID, "draft_digest": draft.digest(),
            "confirmed_by": "fixed-example-host", "confirmed_by_user": True,
        },
        "workspace_registry_path": str(root / "workspace-registry.sqlite3"),
        "entry_qualification": "offline_disposable_v05",
        "runtime_source_root": None,
        "holder": TASK_ID,
        "lease_expires_at": "2999-01-01T00:00:00Z",
        "budget": {
            "requests": MAX_REQUESTS, "tool_calls": MAX_TOOL_CALLS,
            "tokens": MAX_REQUESTS * RESERVED_TOKENS_PER_REQUEST,
            "output_bytes": (MAX_REQUESTS + MAX_TOOL_CALLS) * MAX_BODY_BYTES,
            "wall_seconds": MAX_WALL_SECONDS,
        },
        "capabilities": ["write", "command"],
        "tool_effects": {"apply_patch": "RECONCILABLE_WRITE", "run_tests": "NON_IDEMPOTENT_COMMAND"},
        "artifact_root": str(artifact_root),
        "command_executables": {"python": python},
    }
    host_path = root / "host.json"
    host_path.write_text(json.dumps(host), encoding="utf-8")
    profile = root / "profile.json"
    profile.write_text(json.dumps({"policy_version": "v2", "rules": [
        {"capabilities": [name], "authorization": "allow"} for name in host["capabilities"]
    ]}), encoding="utf-8")
    session = RuntimeSession(
        core_root=resolve_core_root(), workspace=workspace, meta_root=root / "core",
        run_home=root / "runtime", native_host_config=host_path, permission_profile=profile,
        model=model, use_workspace_catalogue=True,
        scheduler_config=SchedulerConfig(max_turns=MAX_REQUESTS),
        native_command_config=NativeCommandConfig(
            executables=(("python", python),), max_timeout_s=CHECK_SECONDS,
            max_output_bytes=MAX_BODY_BYTES,
        ),
        tool_call_bounds=ResourceBounds(
            requests=0, tool_calls=1, tokens=0, output_bytes=MAX_BODY_BYTES,
            wall_seconds=CHECK_SECONDS,
        ),
        model_request_bounds=ResourceBounds(
            requests=1, tool_calls=0, tokens=RESERVED_TOKENS_PER_REQUEST,
            output_bytes=MAX_BODY_BYTES, wall_seconds=REQUEST_SECONDS,
        ),
    )
    # The model gets one filesystem tool. The frozen verifier stays host-dispatched.
    model_tools = ToolRegistry((session.registry.get("apply_patch"),))
    model.bind_tools(lambda: model_tools, session.model_manifest, runtime_control_ids=CONTROLS)
    return session


def _verify(session: RuntimeSession) -> dict:
    dispatcher = NativeVerificationDispatcher(session)
    state = dispatcher.run("example-check")
    pending = [ticket for ticket in session.core.list_approvals() if ticket.status == "PENDING"]
    if state["state"] != "WAITING_FOR_APPROVAL" or len(pending) != 1:
        raise RuntimeError("CHECK_APPROVAL_MISSING")
    ticket = pending[0]
    if ticket.action != "run_tests" or ticket.actual_args != {
        "commands": [CHECK_ARGV], "cwd": ".", "timeout_s": CHECK_SECONDS,
    }:
        raise RuntimeError("UNEXPECTED_CHECK_APPROVAL")
    session.core.host_decide_approval(ticket.request_id, decision="allow")
    state = dispatcher.run("example-check")
    if state["state"] != "EVIDENCE_RECORDED" or len(state["checks"]) != 1:
        raise RuntimeError("CHECK_EVIDENCE_NOT_ADMITTED")
    check = state["checks"][0]
    consumed = session.core.pending_approval_for(ticket.invocation_id)
    if consumed is None or consumed.status != "CONSUMED" or (
        check["invocation_id"] != ticket.invocation_id
    ):
        raise RuntimeError("CHECK_APPROVAL_NOT_CONSUMED")
    return {key: check[key] for key in ("evidence_id", "satisfied", "exit_code")}


def _oracle(workspace: Path) -> dict:
    """Score final fixture bytes directly, independent of Core and model reports."""
    target = workspace / TARGET
    actual = target.read_bytes() if target.is_file() and not target.is_symlink() else b""
    passed = (
        actual == EXPECTED
        and {entry.name for entry in workspace.iterdir()} == {TARGET, CHECKER}
        and (workspace / CHECKER).read_bytes() == CHECKER_BYTES
    )
    return {"passed": passed, "target_sha256": hashlib.sha256(actual).hexdigest()}


def _run(root: Path, model: NativeModelAdapter, report: dict) -> bool:
    session = _session(root, model)
    try:
        session.open(spec_ref=session.core.task_id, idempotency_key=TASK_ID)
        epoch = session.core.current_epoch()
        task = session.core.task_authority(authority_epoch=epoch).projection
        if task is None:
            raise RuntimeError("ADMITTED_TASK_MISSING")
        report["abi"] = session.core.protocol
        report["task_spec"] = {
            "ref": task.spec_ref, "version": task.spec_version, "authority_epoch": epoch,
        }
        result = session.execute_loop()
        if result.outcome is RunOutcome.ASKED_HUMAN:
            snapshot = session.last_run_snapshot
            if snapshot is None or not snapshot.question_id:
                raise RuntimeError("CHECK_QUESTION_MISSING")
            verification = report["verification"] = _verify(session)
            session.inbox_service.submit(
                request_id="answer-check", kind="answer", content=json.dumps(verification),
                payload={"question_id": snapshot.question_id},
            )
            result = session.execute_loop()

        report["runtime_outcome"] = result.outcome.value
        if result.core_decision is not None:
            decision = result.core_decision.model_dump(mode="json")
            report["core_decision"] = {
                "verdict": decision["verdict"], "criteria": [
                    {key: item[key] for key in ("criterion_id", "state", "core_refs")}
                    for item in decision["criteria"]
                ],
            }
            return decision["verdict"] == "PASS"
        return False
    finally:
        try:
            report["workspace_oracle"] = _oracle(session.workspace)
            report["tool_calls"] = [
                {"tool": attempt.tool_id, "phase": attempt.phase, "invocation_id": attempt.invocation_id}
                for linked in session.log.entries
                if (attempt := linked.entry.attempt) is not None
            ] if session.run_id else []
        finally:
            report["core_exit_code"] = session.close()


def _provider_base(endpoint: str) -> str:
    parts = urlsplit(endpoint)
    if (
        parts.scheme != "https" or not parts.hostname or parts.username is not None
        or parts.password is not None or parts.query or parts.fragment
        or any(character.isspace() for character in endpoint)
    ):
        raise ValueError("expected an HTTPS endpoint without credentials, query or fragment")
    # Accessing the parsed port also rejects malformed or out-of-range values.
    _ = parts.port
    path = parts.path.rstrip("/").removesuffix("/chat/completions") or "/v1"
    return urlunsplit((parts.scheme, parts.netloc, path, "", ""))


def _worker(args: argparse.Namespace, report: dict) -> int:
    if args.live:
        # Keep the key in this process, outside the workspace, Core and command environments.
        key = os.environ.pop(args.api_key_env, "")
        if not key:
            report["error"] = "CREDENTIAL_MISSING"
            return 2
        provider, name, base, key_env = args.provider, args.model, args.endpoint, args.api_key_env
        transport = CancellableTransport(
            provider_id=provider, max_response_bytes=MAX_BODY_BYTES, use_proxy=False,
        )
    else:
        key = ""
        provider, name, base, key_env = (
            "fixture", "offline-fixture", "https://example.invalid/v1", "VEYRA_UNUSED",
        )
        transport = OfflineChatCompletions()

    spec = ProviderSpec(
        provider_id=provider, model=name, base_url=base, api_key_env=key_env,
        request_timeout_s=REQUEST_SECONDS, streaming=False, rate_limit=RateLimitProfile(max_retries=0),
    )
    model = NativeModelAdapter(
        spec, protocol="chat_completions", transport=transport, credential_resolver=lambda _: key,
        max_actions=1, max_output_tokens=MAX_OUTPUT_TOKENS, max_input_bytes=MAX_INPUT_BYTES,
        max_output_bytes=MAX_BODY_BYTES, production_wire=True,
    )
    with TemporaryDirectory(prefix="veyra-model-run-") as work:
        try:
            accepted = _run(Path(work), model, report)
        except ProviderFailure as exc:
            report["error"] = exc.kind.value
            accepted = False
        except Exception as exc:  # noqa: BLE001 - public report boundary scrubs untrusted errors.
            report["error"] = type(exc).__name__
            accepted = False
    facts = model.facts
    report["usage"] = {
        "source": "provider_reported" if args.live else "fixture",
        "requests": facts.requests, "reported_requests": facts.usage_reports,
        "complete": facts.usage_complete,
        "input_tokens": facts.cumulative_usage.input_tokens,
        "output_tokens": facts.cumulative_usage.output_tokens,
        "total_tokens": facts.cumulative_usage.total_tokens,
    }
    if args.live and facts.requests:
        report["live_provider_status"] = "LIVE_PROVIDER_EXAMPLE_ATTEMPTED"
    success = (
        accepted and report["workspace_oracle"]["passed"] and facts.usage_complete
        and report["core_exit_code"] == 0
    )
    return 0 if success else 1


def main(*, worker: bool = False) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="allow HTTPS provider requests")
    parser.add_argument("--owner-budget-approved", action="store_true", help="confirm Owner approval")
    parser.add_argument("--provider", help="label for the Chat Completions deployment")
    parser.add_argument("--model", help="provider model ID")
    parser.add_argument("--endpoint", help="HTTPS Chat Completions API base or full endpoint")
    parser.add_argument("--api-key-env", help="name of the environment variable holding the key")
    args = parser.parse_args()
    configuration = (args.provider, args.model, args.endpoint, args.api_key_env)
    if args.live or args.owner_budget_approved or any(configuration):
        if not (args.live and args.owner_budget_approved):
            parser.error("real network access requires --live and --owner-budget-approved")
        if not all(configuration):
            parser.error("live mode requires --provider, --model, --endpoint and --api-key-env")
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", args.api_key_env):
            parser.error("--api-key-env must be an environment variable name")
        try:
            args.endpoint = _provider_base(args.endpoint)
        except ValueError:
            parser.error("--endpoint must be an HTTPS API URL without credentials, query or fragment")

    report = {
        "protocol": "chat_completions", "mode": "live" if args.live else "offline_mock",
        "live_provider_status": NOT_MEASURED, "core_decision": None,
        "verification": None, "workspace_oracle": None, "tool_calls": [], "usage": None,
        "limits": {
            "requests": MAX_REQUESTS, "tool_calls": MAX_TOOL_CALLS,
            "input_bytes_per_request": MAX_INPUT_BYTES,
            "output_tokens_per_request": MAX_OUTPUT_TOKENS,
            "core_reserved_tokens_per_request": RESERVED_TOKENS_PER_REQUEST,
            "core_token_budget": MAX_REQUESTS * RESERVED_TOKENS_PER_REQUEST,
            "wall_seconds": MAX_WALL_SECONDS,
        },
    }
    if worker:
        status = _worker(args, report)
        print(json.dumps(report), flush=True)
        return status

    # An external deadline covers startup, Runtime, verification and shutdown. The worker
    # owns the Core stdin pipe and the verifier's native process-tree handle.
    with TemporaryDirectory(prefix="veyra-model-example-") as root:
        command = [
            sys.executable, "-c",
            "import runpy, sys; runpy.run_path(sys.argv.pop(1), run_name=sys.argv.pop(1))",
            str(Path(__file__).resolve()), WORKER_MODULE, *sys.argv[1:],
        ]
        env = {**os.environ, "TMPDIR": root, "TMP": root, "TEMP": root}
        try:
            process = subprocess.run(
                command, env=env, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                timeout=MAX_WALL_SECONDS, check=False,
            )
        except subprocess.TimeoutExpired:
            report["error"] = "WALL_CLOCK_LIMIT"
        else:
            try:
                worker_report = json.loads(process.stdout)
            except (UnicodeError, ValueError):
                report["error"] = "WORKER_EXITED_WITHOUT_REPORT"
            else:
                print(json.dumps(worker_report))
                return process.returncode
    if args.live:
        report["live_provider_status"] = "LIVE_PROVIDER_ATTEMPT_UNKNOWN"
    print(json.dumps(report))
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
if __name__ == WORKER_MODULE:
    raise SystemExit(main(worker=True))
