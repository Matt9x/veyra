"""Veritas Tool Gateway: the authority boundary between a foreign runtime and the workspace.

Runtime C ("Pi Runtime + Veritas Core") embeds the Pi agent loop as the reasoning /
action-selection engine, but every file/command/git action is dispatched back here.
The gateway wraps the same `ToolRuntime` used by Veritas Native, so both runtimes
share one permission / scope / baseline policy and one evidence model.

Authority rules enforced structurally (not by prompt):

* the foreign runtime can only reach tools this gateway exposes;
* args are validated and clamped by the same ceilings (`tool_limits`);
* every call is logged (tool-calls.jsonl) with its permission decision;
* the gateway never exposes TaskSpec mutation, budget mutation, or DONE.

Auditing the decision that was actually made
--------------------------------------------
The audit record's ``permission_decision`` used to be the literal string ``"ALLOW"``,
written before the call and never revised. So a refusal -- a tool outside the
allow-list, a path escaping the repo root, a command the runtime was not authorised to
run -- was logged as ALLOW with a failure attached. An audit log that reports the
authority layer as permissive in exactly the cases that matter is worse than no log:
it is a record that can be cited against the system's own safety claim.

``ToolRuntime.call`` decides every refusal inside ``authorize()`` and returns it as an
``Observation`` whose status is ``DENIED``. That is the decision, and the audit reads
it. Three values are possible, not two:

    ALLOW    the call got past authorisation (it may still have failed afterwards)
    DENIED   authorisation refused it, or the handler raised a PermissionError
    UNKNOWN  an exception escaped ``call`` itself, so no decision was ever observed

UNKNOWN exists for the same reason ``OUTCOME_UNKNOWN`` exists everywhere else in this
codebase: recording a decision nobody saw is the defect this package is fixing, and
"assume ALLOW" is that defect with a different spelling.
"""

from __future__ import annotations

import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .contracts import ObservationStatus, SideEffectOutcome
from .tools import ToolRuntime

PERMISSION_ALLOW = "ALLOW"
PERMISSION_DENIED = "DENIED"
PERMISSION_UNKNOWN = "UNKNOWN"

# Where the recorded decision came from. Kept in the record so a reader can tell an
# observed decision from a defaulted one without re-deriving it.
PERMISSION_SOURCE_OBSERVATION = "observation.status"
PERMISSION_SOURCE_EXCEPTION = "exception"
PERMISSION_SOURCE_UNOBSERVED = "unobserved"
PERMISSION_SOURCE_HARDCODED = "hardcoded"

LEGACY_GATEWAY_AUDIT_ENV = "VERITAS_LEGACY_GATEWAY_AUDIT"


def _legacy_gateway_audit() -> bool:
    """Test-only escape hatch: the pre-WP-01b audit, which always wrote ALLOW."""
    return os.environ.get(LEGACY_GATEWAY_AUDIT_ENV) == "1"


# Category mapping required by the bake-off protocol (section 7).
TOOL_CATEGORY = {
    "list_files": "READ",
    "read_file": "READ",
    "search": "SEARCH",
    "apply_patch": "EDIT",
    "run_command": "COMMAND",
    "git_status": "GIT",
    "git_diff": "GIT",
    "run_tests": "TEST",
}


def result_class_for(observation: Any) -> str:
    if observation.status in (ObservationStatus.SUCCEEDED, "SUCCEEDED"):
        return "OK"
    if observation.status in (ObservationStatus.OUTCOME_UNKNOWN, "OUTCOME_UNKNOWN"):
        return "UNKNOWN"
    return "FAILED"


def permission_decision_for(observation: Any) -> tuple[str, str]:
    """Read the decision the runtime actually made, from the observation it returned.

    ``authorize()`` is the single authority owner and every refusal it makes comes back
    as a ``DENIED`` observation, so the observation is sufficient -- no re-derivation of
    the policy is needed or wanted here.
    """
    if observation.status in (ObservationStatus.DENIED, "DENIED"):
        return PERMISSION_DENIED, PERMISSION_SOURCE_OBSERVATION
    return PERMISSION_ALLOW, PERMISSION_SOURCE_OBSERVATION


def permission_decision_for_exception(exc: BaseException) -> tuple[str, str]:
    """Decide what an escaped exception says about authorisation -- and admit when it
    says nothing.

    A ``PermissionError`` that reached here was an authority refusal (``call`` catches
    the ones raised inside handlers, so this is the belt-and-braces path). Any other
    exception escaped from a point we cannot attribute: it may have been raised before
    or after authorisation, and guessing ALLOW would reinstate exactly the claim this
    package exists to remove.
    """
    if isinstance(exc, PermissionError):
        return PERMISSION_DENIED, PERMISSION_SOURCE_EXCEPTION
    return PERMISSION_UNKNOWN, PERMISSION_SOURCE_UNOBSERVED


class ToolGateway:
    """Thread-safe tool dispatch + audit log around one ToolRuntime."""

    def __init__(self, runtime: ToolRuntime, log_path: Path):
        self.runtime = runtime
        self.log_path = log_path
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        # Zero point for `t_ms`. None until mark_origin() is called, so an
        # unanchored audit log never pretends to have absolute timings.
        self._origin: float | None = None

    def dispatch(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        started = time.perf_counter()
        legacy = _legacy_gateway_audit()
        try:
            observation = self.runtime.call(name, dict(args or {}))
            if legacy:
                permission_decision, permission_source = PERMISSION_ALLOW, PERMISSION_SOURCE_HARDCODED
            else:
                permission_decision, permission_source = permission_decision_for(observation)
            payload = {
                "tool_name": name,
                "tool_category": TOOL_CATEGORY.get(name, "OTHER"),
                "args_summary": _summarize(args),
                "duration_ms": int((time.perf_counter() - started) * 1000),
                "result_class": result_class_for(observation),
                "failure": observation.error_class,
                "permission_decision": permission_decision,
                "permission_source": permission_source,
                "status": observation.status.value if hasattr(observation.status, "value") else str(observation.status),
                "output": _stringify(observation.data),
                "exit_code": observation.exit_code,
                "truncated": observation.truncated,
                "evidence_refs": list(observation.evidence_refs),
                "invocation_id": observation.invocation_id,
                "side_effect_outcome": observation.side_effect_outcome.value if hasattr(observation.side_effect_outcome, "value") else str(observation.side_effect_outcome),
            }
        except Exception as exc:  # noqa: BLE001 - the runtime must see a tool failure, not a crash
            if legacy:
                permission_decision, permission_source = PERMISSION_ALLOW, PERMISSION_SOURCE_HARDCODED
            else:
                permission_decision, permission_source = permission_decision_for_exception(exc)
            payload = {
                "tool_name": name,
                "tool_category": TOOL_CATEGORY.get(name, "OTHER"),
                "args_summary": _summarize(args),
                "duration_ms": int((time.perf_counter() - started) * 1000),
                "result_class": "FAILED",
                "failure": type(exc).__name__,
                "permission_decision": permission_decision,
                "permission_source": permission_source,
                "status": "FAILED",
                "output": str(exc)[:2000],
                "exit_code": None,
                "truncated": False,
                "evidence_refs": [],
                "invocation_id": f"gw-{time.time_ns()}",
                "side_effect_outcome": SideEffectOutcome.NONE.value,
            }
        if self._origin is not None:
            payload["t_ms"] = int((time.perf_counter() - self._origin) * 1000)
        self._append(payload)
        return payload

    def mark_origin(self, at: float | None = None) -> None:
        """Fix the zero point for `t_ms` on every subsequent audit record.

        The caller sets this to the moment the runtime was invoked for the task,
        so that tool timings from a foreign runtime and from the native runner
        share one origin. Without it the audit log has only per-call durations
        and no way to place a call on the task's timeline -- which is why the Pi
        runtime's time-to-first-tool-call was previously unattributable.
        """
        self._origin = time.perf_counter() if at is None else at

    def _append(self, payload: dict[str, Any]) -> None:
        with self._lock:
            with self.log_path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(payload, ensure_ascii=False) + "\n")


def _summarize(args: dict[str, Any] | None) -> str:
    text = json.dumps(args, ensure_ascii=False, default=str) if args else "{}"
    return text[:400]


def _stringify(data: dict[str, Any]) -> str:
    try:
        text = json.dumps(data, ensure_ascii=False, default=str)
    except Exception:  # noqa: BLE001
        text = str(data)
    return text[:100_000]


class GatewayServer:
    """Minimal JSON/HTTP surface for the embedded foreign runtime."""

    def __init__(self, gateway: ToolGateway, host: str = "127.0.0.1", port: int = 0):
        self.gateway = gateway
        self._server = ThreadingHTTPServer((host, port), self._make_handler())
        self.port = self._server.server_address[1]
        self._thread: threading.Thread | None = None

    def _make_handler(self):
        gateway = self.gateway

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):  # noqa: ANN002 - silence default logging
                return

            def do_GET(self):  # noqa: N802
                if self.path in ("/health", "/healthz"):
                    self._json({"ok": True})
                else:
                    self._json({"ok": False, "error": "not found"}, 404)

            def do_POST(self):  # noqa: N802
                if self.path != "/tool":
                    self._json({"ok": False, "error": "not found"}, 404)
                    return
                try:
                    length = int(self.headers.get("content-length", "0"))
                    body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
                except Exception as exc:  # noqa: BLE001
                    self._json({"ok": False, "error": f"bad json: {exc}"}, 400)
                    return
                name = str(body.get("name", ""))
                if not name:
                    self._json({"ok": False, "error": "missing tool name"}, 400)
                    return
                result = gateway.dispatch(name, body.get("args") or {})
                self._json({"ok": result["result_class"] == "OK", "result": result})

            def _json(self, payload: dict[str, Any], status: int = 200) -> None:
                raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(status)
                self.send_header("content-type", "application/json; charset=utf-8")
                self.send_header("content-length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        return Handler

    def start(self) -> None:
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True, name="veritas-tool-gateway")
        self._thread.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
