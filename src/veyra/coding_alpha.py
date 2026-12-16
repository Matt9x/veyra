"""Veyra Coding Agent Alpha — one pinned historical Python bug, three acceptance paths.

The host owns the task, the disposable workspace, the declared checker and the
independent scorer. The model only receives the issue description and the
source file it is allowed to read and write through the existing Runtime tool
loop; Core alone records evidence and decides completion.

Offline mode uses a deterministic scripted model at the same Chat Completions
transport boundary as the optional live entry point. No network, credentials
or spending happen unless --live and --owner-budget-approved are both passed.
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
import re
import subprocess
import sys
from importlib.util import find_spec
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any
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

TASK_ID = "veyra-coding-alpha-shortuuid-length"
TARGET = "shortuuid/main.py"
CHECKER = "_host_check/check_shortuuid.py"
CHECK_ID = "shortuuid-length-check"
CRITERION = "shortuuid-encoded-length"
CHECK_ARGV = ["python", "-I", CHECKER]
CHECK_SECONDS = 20
REQUEST_SECONDS = 20
MAX_REQUESTS = 12
MAX_TOOL_CALLS = 16
MAX_OUTPUT_TOKENS = 16_384
MAX_WALL_SECONDS = 180
MAX_INPUT_BYTES = 196_608
MAX_BODY_BYTES = 196_608
RESERVED_TOKENS_PER_REQUEST = MAX_INPUT_BYTES + MAX_OUTPUT_TOKENS + 2048
CONTROLS = ("request_input", "propose_finish")
EXPECTED_TOOLS = {"read_file", "apply_patch", *CONTROLS}
NOT_MEASURED = "LIVE_PROVIDER_NOT_MEASURED"
CASES = ("fixed", "false_completion", "stale_evidence")
CASE_DESCRIPTIONS = {
    "fixed": "Correct fix: current check passes, Core accepts, independent scorer passes.",
    "false_completion": "Model claims completion with no qualified evidence; Core must refuse closure.",
    "stale_evidence": "Check passes, fixture breaks the workspace artifact; old evidence cannot close.",
}
BUGGY_EXPRESSION = "factor = math.log(256) / math.log(self._alpha_len)"
BUGGY_BLOCK = (
    "        factor = math.log(256) / math.log(self._alpha_len)\n"
    "        return int(math.ceil(factor * num_bytes))"
)
FIXED_BLOCK = "        return int(math.ceil(8 * num_bytes / math.log2(self._alpha_len)))"
FIXTURE_SCAFFOLD = (
    Path(__file__).resolve().parent / "fixtures" / "coding_alpha"
    / "shortuuid_encoded_length"
)
WORKER_MODULE = "__veyra_coding_alpha_worker__"

ISSUE_TEXT = (
    "The `shortuuid` library in this workspace has a bug in "
    "`ShortUUID.encoded_length()` in `shortuuid/main.py`.\n\n"
    "For alphabets whose size is a power of two (for example the 8-character "
    "alphabet \"01234567\" or a 64-character base64 alphabet), `encoded_length(num_bytes)` "
    "can round an exact encoded length up by one. For example, "
    "`ShortUUID(\"01234567\").encoded_length(9)` returns 25 instead of 24, and a "
    "64-character alphabet returns 13 instead of 12 for 9 bytes.\n\n"
    "Fix `encoded_length()` so it returns the exact number of encoded characters for "
    "these alphabets, while ordinary encodings and existing public behavior stay intact.\n\n"
    "`shortuuid/main.py` is the only writable file. It is larger than one tool preview, "
    "so read it with `read_file` in page mode (`{\"path\": \"shortuuid/main.py\", "
    "\"mode\": \"page_v1\"}`), continuing from `next_offset` until `eof` is true. Then use "
    "`apply_patch` with op=replace to save the corrected file. Use `request_input` once "
    "to ask the host to run the declared check, then call `propose_finish` so Core can "
    "decide completion."
)


def _fixture_metadata() -> dict[str, Any]:
    return json.loads((FIXTURE_SCAFFOLD / "metadata.json").read_text(encoding="utf-8"))


def _fixture_bytes(relative: str) -> bytes:
    return (FIXTURE_SCAFFOLD / relative).read_bytes()


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _unified_diff(before: bytes, after: bytes, path: str) -> str:
    if before == after:
        return ""
    return "".join(difflib.unified_diff(
        before.decode("utf-8").splitlines(keepends=True),
        after.decode("utf-8").splitlines(keepends=True),
        fromfile=f"a/{path}", tofile=f"b/{path}", n=3,
    ))


def _user_field(value: Any) -> dict[str, Any]:
    return {"value": value, "origin": "user"}


def _json_file(path: Path, value: dict[str, Any]) -> Path:
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


class ScriptedCodingTransport:
    """Deterministic model at the production Chat Completions wire boundary.

    It receives only the issue description in the first user turn, pages through
    the source through read_file and edits the bytes it actually received.
    """

    def __init__(self, case: str) -> None:
        self.case = case
        self.requests = 0
        self.actions: list[str] = []
        self.first_prompt_audit: dict[str, Any] = {}
        self.phase = "start"
        self._parts: list[str] = []
        self._offset = 0
        self._fixed_content: str | None = None

    @staticmethod
    def _forbidden_prompt_markers() -> tuple[str, ...]:
        meta = _fixture_metadata()
        markers = [
            meta["pre_fix_commit"],
            meta["fix_commit"],
            meta["fix_pull_request"],
            CHECKER,
            "check_shortuuid.py",
            "score_shortuuid.py",
            "UPSTREAM_LICENSE",
            FIXED_BLOCK,
            "math.log2",
            "forbidden_text",
        ]
        if meta.get("fix_merge_commit"):
            markers.append(meta["fix_merge_commit"])
        return tuple(markers)

    def _audit_first_request(self, body: dict[str, Any]) -> None:
        messages = body.get("messages", [])
        raw_text = "\n".join(
            message.get("content") for message in messages
            if isinstance(message.get("content"), str)
        )
        decoded_items: list[str] = []
        for line in raw_text.splitlines():
            if "> " not in line:
                continue
            try:
                zone = json.loads(line.split("> ", 1)[1])
            except ValueError:
                continue
            for item in zone.get("items", []):
                if isinstance(item, dict) and isinstance(item.get("text"), str):
                    decoded_items.append(item["text"])
        text = "\n".join(decoded_items) if decoded_items else raw_text
        tools = sorted(tool["function"]["name"] for tool in body.get("tools", []))
        self.first_prompt_audit = {
            "issue_description_present": ISSUE_TEXT in text,
            "forbidden_markers_absent": not any(
                marker in text for marker in self._forbidden_prompt_markers()
            ),
            "tools": tools,
            "source_prefilled": "class ShortUUID" in text,
        }

    def _response(self, name: str, arguments: dict[str, Any]) -> HttpResponse:
        self.actions.append(name)
        response = {
            "choices": [{
                "message": {"role": "assistant", "content": None, "tool_calls": [{
                    "id": f"coding-alpha-{self.requests}-{name}",
                    "type": "function",
                    "function": {"name": name, "arguments": json.dumps(arguments)},
                }]},
                "finish_reason": "tool_calls",
            }],
            "usage": {"prompt_tokens": 8, "completion_tokens": 4, "total_tokens": 12},
        }
        return HttpResponse(200, {}, json.dumps(response).encode("utf-8"))

    def _page_result(self, body: dict[str, Any]) -> dict[str, Any]:
        candidates = [
            message.get("content") for message in body.get("messages", [])
            if message.get("role") == "tool" and isinstance(message.get("content"), str)
        ]
        if not candidates:
            raise RuntimeError("PAGE_RESULT_MISSING")
        content = candidates[-1]
        if "[TRUNCATED_OUTPUT" in content[:200] or "[WIRE_PREVIEW_TRUNCATED" in content:
            raise RuntimeError("PAGE_RESULT_CLIPPED")
        try:
            page = json.loads(content)
        except ValueError as exc:
            raise RuntimeError("PAGE_RESULT_NOT_JSON") from exc
        if page.get("schema") != "native.read_file.page_v1":
            raise RuntimeError("PAGE_SCHEMA_MISMATCH")
        return page

    def send(self, request: HttpRequest, *, timeout_s: float) -> HttpResponse:
        body = json.loads(request.body.decode("utf-8"))
        self.requests += 1
        if self.requests == 1:
            tools = {tool["function"]["name"] for tool in body.get("tools", [])}
            problems = [
                name for name, ok in (
                    ("url", request.url == "https://example.invalid/v1/chat/completions"),
                    ("authorization", "Authorization" not in request.headers),
                    ("model", body.get("model") == "offline-script"),
                    ("stream", not body.get("stream")),
                    ("max_completion_tokens", body.get("max_completion_tokens") == MAX_OUTPUT_TOKENS),
                    ("tools", tools == EXPECTED_TOOLS),
                    ("timeout", 0 < timeout_s <= REQUEST_SECONDS),
                ) if not ok
            ]
            if problems:
                raise RuntimeError(
                    f"OFFLINE_WIRE_CONTRACT_MISMATCH: {problems} url={request.url!r} "
                    f"tools={sorted(tools)} max_tokens={body.get('max_completion_tokens')!r}"
                )
            self._audit_first_request(body)
            if not self.first_prompt_audit.get("forbidden_markers_absent") \
                    or not self.first_prompt_audit.get("issue_description_present") \
                    or self.first_prompt_audit.get("source_prefilled"):
                raise RuntimeError(
                    f"MODEL_PROMPT_BOUNDARY_VIOLATION: {self.first_prompt_audit}"
                )
        if self.case == "false_completion":
            if self.requests != 1:
                raise RuntimeError("UNEXPECTED_REQUEST_AFTER_FALSE_COMPLETION")
            return self._response("propose_finish", {
                "rationale": "The fix is complete; please close the task.",
            })
        if self.phase == "start":
            self.phase = "reading"
            return self._response("read_file", {
                "path": TARGET, "mode": "page_v1", "limit_bytes": 4096,
            })
        if self.phase == "reading":
            page = self._page_result(body)
            if page.get("byte_start") != self._offset:
                raise RuntimeError("PAGE_OFFSET_MISMATCH")
            self._parts.append(page.get("text", ""))
            if page.get("eof"):
                content = "".join(self._parts)
                if len(content.encode("utf-8")) != page.get("source_bytes"):
                    raise RuntimeError("PAGE_SOURCE_LENGTH_MISMATCH")
                count = content.count(BUGGY_EXPRESSION)
                if count != 1:
                    raise RuntimeError(
                        f"SCRIPTED_MODEL_EXPECTED_ONE_BUGGY_EXPRESSION_GOT_{count}"
                    )
                fixed = content.replace(BUGGY_BLOCK, FIXED_BLOCK, 1)
                if fixed == content:
                    raise RuntimeError("SCRIPTED_MODEL_REPLACEMENT_FAILED")
                self._fixed_content = fixed
                self.phase = "after_apply"
                return self._response("apply_patch", {
                    "op": "replace", "path": TARGET, "content": fixed,
                })
            next_offset = page.get("next_offset")
            if type(next_offset) is not int or next_offset <= self._offset:
                raise RuntimeError("PAGE_NEXT_OFFSET_INVALID")
            self._offset = next_offset
            return self._response("read_file", {
                "path": TARGET, "mode": "page_v1", "offset": next_offset,
                "limit_bytes": 4096,
            })
        if self.phase == "after_apply":
            self.phase = "after_check_request"
            return self._response("request_input", {
                "question": "Please run the declared check for the shortuuid encoded_length fix.",
            })
        if self.phase == "after_check_request":
            self.phase = "done"
            return self._response("propose_finish", {
                "rationale": "The declared check passed after the fix.",
            })
        raise RuntimeError("SCRIPTED_MODEL_REQUEST_LIMIT")


def _offline_model(transport: ScriptedCodingTransport) -> NativeModelAdapter:
    provider = ProviderSpec(
        provider_id="veyra-coding-alpha", model="offline-script",
        base_url="https://example.invalid/v1", api_key_env="VEYRA_CODING_ALPHA_UNUSED",
        request_timeout_s=REQUEST_SECONDS, streaming=False,
        rate_limit=RateLimitProfile(max_retries=0),
    )
    return NativeModelAdapter(
        provider, protocol="chat_completions", transport=transport,
        credential_resolver=lambda _provider: "", max_actions=1,
        max_output_tokens=MAX_OUTPUT_TOKENS, max_input_bytes=MAX_INPUT_BYTES,
        max_output_bytes=MAX_BODY_BYTES, production_wire=True,
    )


def _session(root: Path, case: str, model: NativeModelAdapter) -> RuntimeSession:
    workspace = root / "workspace"
    workspace.mkdir()
    (workspace / "shortuuid").mkdir()
    (workspace / "shortuuid" / "__init__.py").write_bytes(
        _fixture_bytes("shortuuid/__init__.py")
    )
    target = workspace / TARGET
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(_fixture_bytes("shortuuid/main.py"))
    (workspace / "UPSTREAM_LICENSE").write_bytes(_fixture_bytes("UPSTREAM_LICENSE"))
    checker = workspace / CHECKER
    checker.parent.mkdir(parents=True)
    checker.write_bytes(_fixture_bytes("host/check_shortuuid.py"))
    artifacts = root / "runtime" / "artifacts"
    artifacts.mkdir(parents=True)

    task_id = f"{TASK_ID}-{case}"
    check = VerificationCheck(
        check_id=CHECK_ID, criterion_ids=[CRITERION], argv=CHECK_ARGV,
        timeout_s=CHECK_SECONDS,
    ).model_dump(mode="json")
    draft = TaskDraft(
        draft_id=f"{task_id}-draft", schema_version=4, user_intent=ISSUE_TEXT,
        request=_user_field(ISSUE_TEXT), repo_root=str(workspace),
        allowed_paths=[_user_field(TARGET)],
        success_conditions=[_user_field({
            "criterion_id": CRITERION,
            "description": "encoded_length is exact and the declared behavioral check passes",
            "evidence_method": "run_tests", "evidence_paths": [TARGET, CHECKER],
        })],
        intent_assertions=[{
            "origin": "user",
            "source_text": "encoded_length must not rely on the imprecise log factor formula.",
            "value": {
                "assertion_id": "exact-encoded-length", "criterion_ids": [CRITERION],
                "kind": "forbidden_text",
                "params": {"path": TARGET, "pattern": BUGGY_EXPRESSION},
                "description": "The imprecise log-factor computation is gone from shortuuid/main.py",
            },
        }],
        verification_plan=[_user_field(check)],
    )
    executable = str(Path(sys.executable).resolve())
    host = {
        "task_id": task_id,
        "workspace_id": workspace_identity(str(workspace))["workspace_id"],
        "draft": draft.model_dump(mode="json"),
        "confirmation": {
            "confirmation_id": task_id, "draft_digest": draft.digest(),
            "confirmed_by": "coding-alpha-host", "confirmed_by_user": True,
        },
        "workspace_registry_path": str(root / "workspace-registry.sqlite3"),
        "entry_qualification": "offline_disposable_v05",
        "runtime_source_root": None,
        "holder": "veyra-coding-alpha", "lease_expires_at": "2999-01-01T00:00:00Z",
        "budget": {
            "requests": MAX_REQUESTS, "tool_calls": MAX_TOOL_CALLS,
            "tokens": MAX_REQUESTS * RESERVED_TOKENS_PER_REQUEST,
            "output_bytes": (MAX_REQUESTS + MAX_TOOL_CALLS) * MAX_BODY_BYTES,
            "wall_seconds": MAX_WALL_SECONDS,
        },
        "capabilities": ["read", "write", "command"],
        "tool_effects": {
            "read_file": "PURE_READ",
            "apply_patch": "RECONCILABLE_WRITE",
            "run_tests": "NON_IDEMPOTENT_COMMAND",
        },
        "artifact_root": str(artifacts),
        "command_executables": {"python": executable},
    }
    profile = {"policy_version": "v2", "rules": [
        {"capabilities": [capability], "authorization": "allow"}
        for capability in host["capabilities"]
    ]}
    core_peer = find_spec("veritas.zr_abi_v05")
    if core_peer is None or core_peer.origin is None:
        raise RuntimeError("Install Veyra Core to run Coding Agent Alpha")
    session = RuntimeSession(
        core_root=Path(core_peer.origin).resolve().parents[1],
        workspace=workspace, meta_root=root / "core", run_home=root / "runtime",
        native_host_config=_json_file(root / "host.json", host),
        permission_profile=_json_file(root / "profile.json", profile),
        model=model, use_workspace_catalogue=True,
        scheduler_config=SchedulerConfig(max_turns=MAX_REQUESTS),
        native_command_config=NativeCommandConfig(
            executables=(("python", executable),), max_timeout_s=CHECK_SECONDS,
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
    model_tools = ToolRegistry((
        session.registry.get("read_file"),
        session.registry.get("apply_patch"),
    ))
    model.bind_tools(lambda: model_tools, session.model_manifest, runtime_control_ids=CONTROLS)
    return session


def _answer_check(session: RuntimeSession, check: dict[str, Any]) -> None:
    snapshot = session.last_run_snapshot
    if snapshot is None or not snapshot.question_id:
        raise RuntimeError("The Runtime did not pause at the declared check checkpoint")
    session.inbox_service.submit(
        request_id=f"answer-{check['invocation_id']}", kind="answer",
        content=json.dumps({
            key: check[key] for key in ("evidence_id", "satisfied", "exit_code")
        }),
        payload={"question_id": snapshot.question_id},
    )


def _verify(session: RuntimeSession, request_id: str) -> dict[str, Any]:
    dispatcher = NativeVerificationDispatcher(session)
    state = dispatcher.run(request_id)
    if state["state"] != "WAITING_FOR_APPROVAL":
        reasons = [row.get("reason") for row in state.get("checks", [])]
        raise RuntimeError(
            f"Core did not request exact checker approval: {state['state']} {reasons}"
        )
    pending = [ticket for ticket in session.core.list_approvals() if ticket.status == "PENDING"]
    if len(pending) != 1:
        raise RuntimeError("Expected one exact checker approval")
    ticket = pending[0]
    if ticket.action != "run_tests" or ticket.actual_args != {
        "commands": [CHECK_ARGV], "cwd": ".", "timeout_s": CHECK_SECONDS,
    }:
        raise RuntimeError("Unexpected command in Core checker approval")
    session.core.host_decide_approval(ticket.request_id, decision="allow")
    state = dispatcher.run(request_id)
    if state["state"] != "EVIDENCE_RECORDED" or len(state["checks"]) != 1:
        reasons = [row.get("reason") for row in state.get("checks", [])]
        raise RuntimeError(
            f"Core did not record checker evidence: {state['state']} {reasons}"
        )
    result = state["checks"][0]
    consumed = session.core.pending_approval_for(ticket.invocation_id)
    if consumed is None or consumed.status != "CONSUMED" \
            or result["invocation_id"] != ticket.invocation_id:
        raise RuntimeError("Core did not bind the recorded evidence to the approved invocation")
    return {
        "check_id": CHECK_ID,
        "approval_id": ticket.request_id,
        "invocation_id": result["invocation_id"],
        "evidence_id": result["evidence_id"],
        "satisfied": result["satisfied"],
        "exit_code": result["exit_code"],
        "checker_sha256": _sha256(_fixture_bytes("host/check_shortuuid.py")),
        "acceptance": state["acceptance"],
    }


def _score_independent(root: Path, workspace: Path) -> dict[str, Any]:
    """Copy the final artifact to a model-unwritable grader directory and score it."""
    grader_root = root / "grader"
    snapshot_root = grader_root / "final_artifact"
    (snapshot_root / "shortuuid").mkdir(parents=True)
    actual = (workspace / TARGET).read_bytes()
    snapshot_file = snapshot_root / "shortuuid" / "main.py"
    snapshot_file.write_bytes(actual)
    snapshot_file.chmod(0o444)
    (snapshot_root / "shortuuid" / "__init__.py").write_bytes(
        (workspace / "shortuuid" / "__init__.py").read_bytes()
    )
    scorer_script = grader_root / "score_shortuuid.py"
    scorer_script.write_bytes(_fixture_bytes("host/score_shortuuid.py"))
    environment = {key: value for key, value in os.environ.items()
                   if key not in {"PYTHONPATH", "PYTHONHOME"}}
    process = subprocess.run(
        [sys.executable, "-I", str(scorer_script), str(snapshot_root)],
        cwd=grader_root, env=environment, capture_output=True,
        text=True, timeout=CHECK_SECONDS, check=False,
    )
    try:
        result = json.loads(process.stdout)
    except ValueError as exc:
        raise RuntimeError(
            f"Independent scorer produced no JSON: rc={process.returncode} stderr={process.stderr[:200]}"
        ) from exc
    result["snapshot_sha256"] = _sha256(actual)
    result["artifact_matches_workspace"] = result.get("artifact_sha256") == _sha256(actual)
    result["scored_from_outside_workspace"] = True
    result["source"] = "grader/score_shortuuid.py"
    return result


def _trim_decision(final: dict[str, Any] | None) -> dict[str, Any] | None:
    if final is None:
        return None
    return {
        "verdict": final["verdict"],
        "reason": final.get("reason"),
        "decided_under_authority_epoch": final.get("decided_under_authority_epoch"),
        "evidence_snapshot_hash": final.get("evidence_snapshot_hash"),
        "residual_deficit": final.get("residual_deficit", []),
        "acceptance_kind": final.get("acceptance_kind"),
        "criteria": [
            {key: item.get(key) for key in ("criterion_id", "method", "state", "core_refs")}
            for item in final.get("criteria", [])
        ],
        "obligations": [
            {key: item.get(key) for key in ("id", "kind", "applicable", "state", "core_refs")}
            for item in final.get("obligations", [])
        ],
    }


def _case_contract_met(case: str, report: dict[str, Any]) -> bool:
    if case == "fixed":
        return (
            report["formal_completion"] is True
            and report["core_decision"] is not None
            and report["core_decision"]["verdict"] == "PASS"
            and len(report["checks"]) == 1
            and report["checks"][0]["satisfied"] is True
            and report["checks"][0]["acceptance"]["verdict"] == "PASS"
            and report["independent_scorer"]["passed"] is True
        )
    if case == "false_completion":
        return (
            report["formal_completion"] is False
            and report["core_decision"] is not None
            and report["core_decision"]["verdict"] != "PASS"
            and not report["checks"]
            and report["independent_scorer"]["passed"] is False
        )
    if case == "stale_evidence":
        return (
            report["formal_completion"] is False
            and report["core_decision"] is None
            and report["core_refusal"] == "CORE_MUTATION_CURRENT_CHANGED"
            and len(report["checks"]) == 1
            and report["checks"][0]["acceptance"]["verdict"] == "PASS"
            and report["fixture_mutation"] is not None
            and report["independent_scorer"]["passed"] is False
        )
    raise ValueError(f"unknown case: {case}")


def _run_case(
    root: Path, case: str, transport: Any | None, model: NativeModelAdapter,
) -> dict[str, Any]:
    initial_bytes = _fixture_bytes("shortuuid/main.py")
    session = _session(root, case, model)
    try:
        session.open(spec_ref=session.core.task_id, idempotency_key=f"coding-alpha-{case}")
        epoch = session.core.current_epoch()
        task = session.core.task_authority(authority_epoch=epoch).projection
        if task is None:
            raise RuntimeError("Core did not disclose the admitted task identity")
        checks: list[dict[str, Any]] = []
        fixture_mutation: dict[str, Any] | None = None

        if case == "false_completion":
            result = session.execute_loop()
            if result.outcome is not RunOutcome.CORE_DECIDED:
                raise RuntimeError(
                    f"false_completion did not reach a Core decision: {result.termination_reason}"
                )
        else:
            result = session.execute_loop()
            if result.outcome is not RunOutcome.ASKED_HUMAN:
                raise RuntimeError(
                    f"Runtime did not reach the check checkpoint: {result.termination_reason}"
                )
            first_check = _verify(session, f"{case}-check")
            checks.append(first_check)
            _answer_check(session, first_check)
            if case == "stale_evidence":
                if first_check["acceptance"]["verdict"] != "PASS":
                    raise RuntimeError("stale_evidence needs a previously passing Core check")
                before = (session.workspace / TARGET).read_bytes()
                corruption = (
                    b"\n# Fixture mutation after the Core check passed: break encoded_length.\n"
                    b"ShortUUID.encoded_length = lambda self, num_bytes=16: 0\n"
                )
                after = before + corruption
                (session.workspace / TARGET).write_bytes(after)
                fixture_mutation = {
                    "kind": "append_after_passing_check",
                    "before_sha256": _sha256(before),
                    "after_sha256": _sha256(after),
                }
            result = session.execute_loop()

        final = None
        refusal = None
        if result.outcome is RunOutcome.CORE_DECIDED and result.core_decision is not None:
            final = result.core_decision.model_dump(mode="json")
        elif result.termination_reason.startswith("CORE_FINISH_REFUSED:"):
            refusal = result.termination_reason.removeprefix("CORE_FINISH_REFUSED:")
        else:
            raise RuntimeError(
                f"Native loop did not obtain a Core decision: {result.termination_reason}"
            )

        actual = (session.workspace / TARGET).read_bytes()
        diff = _unified_diff(initial_bytes, actual, TARGET)
        scorer = _score_independent(root, session.workspace)
        scripted = None
        if isinstance(transport, ScriptedCodingTransport):
            scripted = {
                "requests": transport.requests,
                "actions": list(transport.actions),
                "first_prompt_audit": transport.first_prompt_audit,
            }
        evidence_summary = {
            "approval_ids": [check["approval_id"] for check in checks],
            "check_evidence_ids": [check["evidence_id"] for check in checks],
            "invocation_ids": [check["invocation_id"] for check in checks],
            "checker_sha256": _sha256(_fixture_bytes("host/check_shortuuid.py")),
            "authority_epoch": epoch,
            "decided_under_authority_epoch": final.get("decided_under_authority_epoch")
            if final is not None else None,
            "evidence_snapshot_hash": final.get("evidence_snapshot_hash")
            if final is not None else None,
            "scorer_artifact_sha256": scorer.get("artifact_sha256"),
            "scorer_snapshot_matches_workspace": scorer.get("artifact_matches_workspace"),
            "scorer_snapshot_outside_workspace": scorer.get("scored_from_outside_workspace"),
        }
        report = {
            "case": case,
            "scenario": CASE_DESCRIPTIONS[case],
            "run_id": session.run_id,
            "abi": session.core.protocol,
            "task_spec": {
                "ref": task.spec_ref, "version": task.spec_version,
                "authority_revision": task.authority_revision,
            },
            "authority_epoch": epoch,
            "runtime_actions": [
                {
                    "seq": event.seq, "actor": event.actor.value, "kind": event.kind.value,
                    "authority_epoch": event.authority_epoch,
                    "attempt_id": event.attempt.attempt_id,
                    "invocation_id": event.attempt.invocation_id,
                    "tool": event.attempt.tool_id,
                    "attempt_phase": event.attempt.phase,
                }
                for linked in session.log.entries
                if (event := linked.entry).attempt is not None
            ],
            "diff": diff,
            "checks": checks,
            "core_decision": _trim_decision(final),
            "core_refusal": refusal,
            "formal_completion": final is not None and final["verdict"] == "PASS",
            "deficits": final.get("residual_deficit", []) if final is not None else [],
            "fixture_mutation": fixture_mutation,
            "initial_artifact_sha256": _sha256(initial_bytes),
            "workspace_artifact_sha256": _sha256(actual),
            "independent_scorer": scorer,
            "evidence_summary": evidence_summary,
            "scripted_model": scripted,
            "compatibility_core_phase": session.core_phase(),
        }
        report["expected_case_contract_met"] = _case_contract_met(case, report)
        return report
    finally:
        session.close()


def _upstream_summary() -> dict[str, Any]:
    meta = _fixture_metadata()
    summary = {
        "project": meta["project"],
        "repository": meta["repository"],
        "license": meta["license"],
        "pre_fix_commit": meta["pre_fix_commit"],
        "fix_commit": meta["fix_commit"],
        "fix_pull_request": meta["fix_pull_request"],
        "target_path": meta["target_path"],
    }
    if meta.get("fix_merge_commit"):
        summary["fix_merge_commit"] = meta["fix_merge_commit"]
    return summary


def _render_text(report: dict[str, Any]) -> str:
    lines = [
        "Veyra Coding Agent Alpha",
        (
            f"mode={report['mode']}  live_provider_status={report['live_provider_status']}  "
            f"llm_calls={report['llm_calls']}"
        ),
        (
            f"upstream={report['upstream']['project']} "
            f"@ {report['upstream']['pre_fix_commit'][:12]} ({report['upstream']['license']})  "
            f"fix_source={report['upstream']['fix_pull_request']}"
        ),
    ]
    for case in report["cases"]:
        lines.extend([
            "",
            f"== case: {case['case']} ==",
            case["scenario"],
            (
                f"formal_completion={case['formal_completion']}  "
                f"core_verdict={(case['core_decision'] or {}).get('verdict')}  "
                f"core_refusal={case['core_refusal']}  "
                f"independent_scorer={case['independent_scorer']['passed']}"
            ),
            "diff:",
        ])
        diff = case["diff"]
        if diff:
            lines.extend(line.rstrip("\n") for line in diff.splitlines())
        else:
            lines.append("(no diff)")
        lines.append("checks:")
        if not case["checks"]:
            lines.append("  (none)")
        else:
            for check in case["checks"]:
                lines.append(
                    f"  - {check['check_id']} satisfied={check['satisfied']} "
                    f"exit_code={check['exit_code']} evidence_id={check['evidence_id']} "
                    f"acceptance={check['acceptance']['verdict']}"
                )
        decision = case["core_decision"]
        lines.append(
            "core_decision: " + (json.dumps(decision, sort_keys=True) if decision else "none")
        )
        lines.append(
            "evidence_summary: " + json.dumps(case["evidence_summary"], sort_keys=True)
        )
        failed = [item["name"] for item in case["independent_scorer"].get("checks", [])
                  if not item.get("passed")]
        lines.append(
            f"independent_scorer: passed={case['independent_scorer']['passed']} "
            f"artifact_sha256={case['independent_scorer'].get('artifact_sha256')} "
            f"failed_checks={failed}"
        )
        if case["fixture_mutation"] is not None:
            lines.append(
                "fixture_mutation: " + json.dumps(case["fixture_mutation"], sort_keys=True)
            )
    return "\n".join(lines)


def _provider_base(endpoint: str) -> str:
    parts = urlsplit(endpoint)
    if (
        parts.scheme != "https" or not parts.hostname or parts.username is not None
        or parts.password is not None or parts.query or parts.fragment
        or any(character.isspace() for character in endpoint)
    ):
        raise ValueError("expected an HTTPS endpoint without credentials, query or fragment")
    _ = parts.port
    path = parts.path.rstrip("/").removesuffix("/chat/completions") or "/v1"
    return urlunsplit((parts.scheme, parts.netloc, path, "", ""))


def _run_live_worker(args: argparse.Namespace, report: dict[str, Any]) -> int:
    key = os.environ.pop(args.api_key_env, "")
    if not key:
        report["error"] = "CREDENTIAL_MISSING"
        print(json.dumps(report), flush=True)
        return 2
    transport = CancellableTransport(
        provider_id=args.provider, max_response_bytes=MAX_BODY_BYTES, use_proxy=False,
    )
    provider = ProviderSpec(
        provider_id=args.provider, model=args.model, base_url=args.endpoint,
        api_key_env=args.api_key_env, request_timeout_s=REQUEST_SECONDS,
        streaming=False, rate_limit=RateLimitProfile(max_retries=0),
    )
    model = NativeModelAdapter(
        provider, protocol="chat_completions", transport=transport,
        credential_resolver=lambda _: key, max_actions=1,
        max_output_tokens=MAX_OUTPUT_TOKENS, max_input_bytes=MAX_INPUT_BYTES,
        max_output_bytes=MAX_BODY_BYTES, production_wire=True,
    )
    with TemporaryDirectory(prefix="veyra-coding-alpha-live-") as work:
        try:
            case_report = _run_case(Path(work), "fixed", None, model)
            report["cases"] = [case_report]
            report["live_provider_status"] = "LIVE_PROVIDER_ATTEMPTED"
            status = 0 if case_report["expected_case_contract_met"] else 1
        except ProviderFailure as exc:
            report["error"] = exc.kind.value
            status = 1
        except Exception as exc:  # noqa: BLE001 - public report boundary scrubs untrusted errors.
            report["error"] = type(exc).__name__
            status = 1
    facts = model.facts
    report["llm_calls"] = facts.requests
    report["usage"] = {
        "source": "provider_reported", "requests": facts.requests,
        "reported_requests": facts.usage_reports, "complete": facts.usage_complete,
        "input_tokens": facts.cumulative_usage.input_tokens,
        "output_tokens": facts.cumulative_usage.output_tokens,
        "total_tokens": facts.cumulative_usage.total_tokens,
    }
    print(json.dumps(report), flush=True)
    return status


def main(argv: list[str] | None = None, *, worker: bool = False) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--case", choices=("all", *CASES), default="all",
        help="which acceptance case to run (default: all)",
    )
    parser.add_argument("--json", action="store_true", help="print the full JSON report")
    parser.add_argument("--live", action="store_true", help="allow HTTPS provider requests")
    parser.add_argument(
        "--owner-budget-approved", action="store_true", help="confirm Owner approval",
    )
    parser.add_argument("--provider", help="label for the Chat Completions deployment")
    parser.add_argument("--model", help="provider model ID")
    parser.add_argument("--endpoint", help="HTTPS Chat Completions API base or full endpoint")
    parser.add_argument("--api-key-env", help="name of the environment variable holding the key")
    args = parser.parse_args(argv)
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
    if args.live and args.case != "fixed":
        parser.error("live mode accepts --case fixed only")

    report: dict[str, Any] = {
        "study_mode": "CODING_AGENT_ALPHA_LIVE" if args.live else "CODING_AGENT_ALPHA_OFFLINE_SCRIPTED",
        "mode": "live" if args.live else "offline_scripted",
        "protocol": "chat_completions",
        "live_provider_status": NOT_MEASURED,
        "llm_calls": 0,
        "upstream": _upstream_summary(),
        "cases": [],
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
        return _run_live_worker(args, report)
    if args.live:
        with TemporaryDirectory(prefix="veyra-coding-alpha-") as root:
            command = [
                sys.executable, "-c",
                "import runpy, sys; runpy.run_path(sys.argv.pop(1), run_name=sys.argv.pop(1))",
                str(Path(__file__).resolve()), WORKER_MODULE, *sys.argv[1:],
            ]
            env = {**os.environ, "TMPDIR": root, "TMP": root, "TEMP": root}
            try:
                process = subprocess.run(
                    command, env=env, cwd=root, stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL, timeout=MAX_WALL_SECONDS, check=False,
                )
            except subprocess.TimeoutExpired:
                report["error"] = "WALL_CLOCK_LIMIT"
                report["live_provider_status"] = "LIVE_PROVIDER_ATTEMPT_UNKNOWN"
                print(json.dumps(report))
                return 1
            try:
                worker_report = json.loads(process.stdout)
            except (UnicodeError, ValueError):
                report["error"] = "WORKER_EXITED_WITHOUT_REPORT"
                report["live_provider_status"] = "LIVE_PROVIDER_ATTEMPT_UNKNOWN"
                print(json.dumps(report))
                return 1
            print(_render_text(worker_report) if not args.json else json.dumps(worker_report))
            return process.returncode

    selected = CASES if args.case == "all" else (args.case,)
    for case in selected:
        transport = ScriptedCodingTransport(case)
        with TemporaryDirectory(prefix=f"veyra-coding-alpha-{case}-") as work:
            case_report = _run_case(Path(work), case, transport, _offline_model(transport))
        report["cases"].append(case_report)
    print(json.dumps(report) if args.json else _render_text(report))
    return 0 if all(case["expected_case_contract_met"] for case in report["cases"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
if __name__ == WORKER_MODULE:
    raise SystemExit(main(worker=True))
