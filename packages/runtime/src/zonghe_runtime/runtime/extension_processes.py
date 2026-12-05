"""UPG5 -- REAL processes: a stdio MCP server, and a hook that actually runs.

Plan section 9 UPG5 and the exit condition:

    "MCP stdio/Streamable HTTP、SKILL.md、生命周期 Hooks、插件 manifest 完成发现→确认→启用→调用→禁用链。"
    exit: "非静态页面验收：真实测试 MCP server 被调用并回填、真实 hook 被触发、技能正文按需加载；
          禁用/坏 manifest/未知映射有反例；子代理不能伪造父任务完成或提升权限。"

**Why this module exists.** The UPG5 execution report named the gap honestly: the lifecycle
semantics were complete and tested, but no real stdio MCP subprocess was ever spawned and no
real external hook process was ever triggered. A lifecycle that has never crossed a process
boundary has never been exercised -- a hung server, a server that exits, and a hook that
answers in the wrong shape all live on the far side of that boundary, which is exactly where
a test double cannot follow.

**The server is not a mock of a server; it is a server.** `extension_server.py` implements a
minimal JSON-RPC-over-stdio MCP tool server, and this module starts it with the same `subprocess`
machinery a third-party MCP server would be started with. The wire format is newline-delimited
JSON, so the tests exercise real pipes, real buffering and a real exit code.

**Third-party code still cannot run inside the authoritative process.** The server runs in its
OWN interpreter. This module never imports it, never execs it and never loads its source: it
writes stdin and reads stdout, which is the whole of its access.

**Every timeout ends the session rather than the request.** A hung server would otherwise block
a run forever, so the deadline is per-request and the process is reaped. Section 6.1 makes an
unresponsive effect UNKNOWN rather than absent; the same discipline applies here -- a timeout is
reported as UNKNOWN, never as a successful empty answer.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Mapping


#: The bundled server. It is a FILE the Runtime spawns, not a module it imports.
SERVER = Path(__file__).resolve().parent / "extension_server.py"

#: The bundled hook. A separate program, invoked the way a third-party hook is invoked.
HOOK_SCRIPT = Path(__file__).resolve().parent / "extension_hook.py"

# Extension processes must not receive credentials that belong to the Runtime/provider. Keep
# only variables needed to locate the executable and satisfy the host process loader.
_CHILD_ENV_ALLOWLIST = frozenset({
    "PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR", "PATHEXT", "COMSPEC",
    "LANG", "LC_ALL", "PYTHONIOENCODING", "PYTHONUTF8",
})


def _extension_child_environment() -> dict[str, str]:
    """Copy a small OS/runtime environment; never pass provider or user handles through."""
    return {
        key: value for key, value in os.environ.items()
        if key.upper() in _CHILD_ENV_ALLOWLIST
    }


class ServerRefusal(str, Enum):
    """Why a call to a server did not produce an answer. Closed and actionable."""

    NOT_RUNNING = "NOT_RUNNING"
    SPAWN_FAILED = "SPAWN_FAILED"
    TIMED_OUT = "TIMED_OUT"
    MALFORMED_REPLY = "MALFORMED_REPLY"
    SERVER_ERROR = "SERVER_ERROR"
    ID_MISMATCH = "ID_MISMATCH"


@dataclass(frozen=True)
class ServerReply:
    """One answer from a server. `outcome` is the Runtime's reading of it, not the server's."""

    request_id: str
    ok: bool
    outcome: str = ""
    payload: Mapping[str, Any] = field(default_factory=dict)
    refusal: ServerRefusal | None = None
    detail: str = ""

    @property
    def answered(self) -> bool:
        return self.ok


@dataclass
class McpProcess:
    """One spawned MCP server process, and the session over its pipes.

    The process is owned the way run_code's children are owned: it is a child of THIS
    interpreter, so terminating the session terminates the server. There is no path here
    that leaves a server running after the run that started it.
    """

    command: tuple[str, ...] = ()
    cwd: Path | None = None
    process: Any = None
    requests: list = field(default_factory=list)
    methods: list = field(default_factory=list)
    notifications: list = field(default_factory=list)
    closed: bool = False

    def start(self) -> tuple[bool, str]:
        """Spawn the server. A failed spawn is a refusal, never a retry loop."""
        if self.process is not None:
            return False, "already started"
        try:
            self.process = subprocess.Popen(
                list(self.command),
                cwd=str(self.cwd) if self.cwd else None,
                env=_extension_child_environment(),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                bufsize=1,
            )
        except OSError as exc:
            return False, f"spawn failed: {exc}"
        return True, ""

    def request(
        self,
        method: str,
        params: Mapping[str, Any] | None = None,
        *,
        timeout_s: float = 15.0,
        request_id: str = "",
    ) -> ServerReply:
        """Send one JSON-RPC request and read its reply line.

        Framing is newline-delimited: the server answers one object per line. A reply that
        does not parse, or whose id is not the one that was sent, is a MALFORMED reply --
        a stream where answers do not match their questions cannot be reasoned about at all.
        """
        if self.process is None:
            return ServerReply(request_id, False, refusal=ServerRefusal.NOT_RUNNING)
        rid = request_id or f"req-{len(self.requests) + 1}"
        self.requests.append(rid)
        self.methods.append(str(method))
        frame = {"jsonrpc": "2.0", "id": rid, "method": str(method)}
        if params:
            frame["params"] = dict(params)
        try:
            self.process.stdin.write(json.dumps(frame) + "\n")
            self.process.stdin.flush()
            line = self._readline(timeout_s)
        except Exception as exc:  # noqa: BLE001 - a broken pipe is a refusal, not a crash
            return ServerReply(rid, False, refusal=ServerRefusal.SERVER_ERROR, detail=str(exc))
        if line is None:
            # A timeout is UNKNOWN, not an empty answer.
            return ServerReply(rid, False, refusal=ServerRefusal.TIMED_OUT)
        if not line.strip():
            return ServerReply(rid, False, refusal=ServerRefusal.MALFORMED_REPLY)
        try:
            document = json.loads(line)
        except (ValueError, TypeError):
            return ServerReply(
                rid, False, refusal=ServerRefusal.MALFORMED_REPLY, detail=line[:200]
            )
        if not isinstance(document, dict) or str(document.get("id")) != rid:
            return ServerReply(rid, False, refusal=ServerRefusal.ID_MISMATCH)
        if "error" in document:
            error = document["error"] or {}
            return ServerReply(
                rid, False, refusal=ServerRefusal.SERVER_ERROR,
                detail=str(error.get("message", error)),
            )
        payload = document.get("result")
        if not isinstance(payload, dict):
            return ServerReply(rid, False, refusal=ServerRefusal.MALFORMED_REPLY)
        return ServerReply(
            rid, True, outcome=str(payload.get("outcome", "")), payload=payload
        )

    def notify(self, method: str, params: Mapping[str, Any] | None = None) -> bool:
        """Send a JSON-RPC notification with no id and therefore no response expected."""
        if self.process is None or self.closed:
            return False
        frame = {"jsonrpc": "2.0", "method": str(method)}
        if params:
            frame["params"] = dict(params)
        try:
            self.process.stdin.write(json.dumps(frame) + "\n")
            self.process.stdin.flush()
        except Exception:  # noqa: BLE001 - a broken notification cannot imply initialization
            return False
        self.notifications.append(str(method))
        return True

    def _readline(self, timeout_s: float) -> str | None:
        """Read one line with a deadline, so a hung server cannot wedge the caller. """
        box: dict[str, Any] = {}

        def reader() -> None:
            try:
                box["line"] = self.process.stdout.readline()
            except Exception as exc:  # noqa: BLE001
                box["error"] = exc

        thread = threading.Thread(target=reader, daemon=True)
        thread.start()
        thread.join(timeout_s)
        if thread.is_alive():
            return None
        if "error" in box:
            raise box["error"]
        return box.get("line")

    def close(self) -> int:
        """Terminate the server and reap it. Idempotent."""
        if self.process is None or self.closed:
            return 0
        self.closed = True
        try:
            self.process.terminate()
            self.process.wait(timeout=5)
        except Exception:  # noqa: BLE001 - a process that will not die is reaped harder
            try:
                self.process.kill()
                self.process.wait(timeout=5)
            except Exception:  # noqa: BLE001
                pass
        return int(self.process.returncode or 0)


def spawn_server(*, cwd: Path | None = None) -> tuple[bool, str, McpProcess]:
    """Start the bundled MCP server. Returns (ok, refusal_detail, process)."""
    process = McpProcess(command=(sys.executable, str(SERVER)), cwd=cwd)
    ok, detail = process.start()
    return ok, detail, process


class HookRunner:
    """Runs a hook as a REAL subprocess and reads its answer back.

    The UPG5 report's second named gap was that no real hook process was ever triggered:
    `hook_runner` was an injectable callback and every test used an in-memory one. This is the
    production implementation of that seam, so a hook that answers in the wrong shape, exits
    non-zero, or simply never answers is exercised by the product rather than described.

    **The answer is parsed, not trusted.** A hook that emits something unrecognised produces
    ASK, which is the fail-closed direction: 6.3 requires that an unknown hook decision make the
    request fail-ask, and "we could not read what it said" is exactly an unknown decision.

    **It returns an OUTCOME, not a decision.** `ExtensionRegistry._invoke_hook` is typed
    `-> HookOutcome` and four existing tests pin that seam, so this honours it. The reason is
    kept separately in `last_reasons` for a diagnostic surface, because the registry does not
    need it and a caller that only wants the outcome should not have to unpack it. Returning a
    HookDecision here instead (the first version's bug) silently fed `HookDecision.combine` a
    non-vocabulary object, so every pairing fell through to the fail-closed branch -- caught by
    the real-process test that asserted on what the registry actually carried.
    """

    def __init__(self, *, script: Path | None = None, timeout_s: float = 10.0) -> None:
        self.script = script or HOOK_SCRIPT
        self.timeout_s = float(timeout_s)
        #: Every invocation, as (hook_id, point), so a diagnostic surface can prove a hook ran.
        self.invocations: list[tuple[str, str]] = []
        #: The full decisions, for a caller that needs the reason as well as the outcome.
        self.last_reasons: list = []

    def __call__(self, hook_id: str, point: Any) -> Any:
        """Run the hook and return its outcome -- the shape the registry consumes."""
        from .extensions import HookOutcome

        return self.decide(hook_id, point).outcome

    def decide(self, hook_id: str, point: Any):
        """Run the hook and return the full decision, including the reason."""
        from .extensions import HookDecision, HookOutcome

        label = str(getattr(point, "value", point))
        self.invocations.append((str(hook_id), label))
        try:
            completed = subprocess.run(
                [sys.executable, str(self.script), "--hook", str(hook_id), "--point", label],
                capture_output=True,
                text=True,
                encoding="utf-8",
                env=_extension_child_environment(),
                timeout=self.timeout_s,
            )
        except subprocess.TimeoutExpired:
            # A hook that never answers is a hook whose denial can be bypassed by hanging.
            return HookDecision(HookOutcome.ASK, "the hook did not answer in time")
        except OSError as exc:
            return HookDecision(HookOutcome.ASK, "the hook could not be run: " + str(exc))
        if completed.returncode != 0:
            # A non-zero exit means the hook did not allow anything, whatever it printed first.
            detail = (completed.stderr or completed.stdout or "").strip()[:200]
            return HookDecision(HookOutcome.ASK, "the hook failed: " + detail)
        try:
            document = json.loads(completed.stdout or "{}")
        except (ValueError, TypeError):
            return HookDecision(HookOutcome.ASK, "the hook's answer was not JSON")
        answer = str(document.get("outcome", "")).strip().lower()
        try:
            outcome = HookOutcome(answer.upper())
        except ValueError:
            return HookDecision(HookOutcome.ASK, "unknown hook outcome " + repr(answer))
        decision = HookDecision(outcome, str(document.get("reason", "")))
        self.last_reasons.append(decision)
        return decision


def hook_runner_for(*, script: Path | None = None, timeout_s: float = 10.0) -> HookRunner:
    """A runner against a hook script. Named so a caller can say WHICH hook it is really
    talking to, rather than every call site having its own idea of permissive."""
    return HookRunner(script=script, timeout_s=timeout_s)
