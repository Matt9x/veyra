"""Broker-invoked extension Hook processes with bounded raw capture."""

from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from .extensions import HookOutcome
from .native_commands import NativeCommandAdapter, NativeCommandCapture, NativeCommandConfig
from .tool_args import args_digest_of
from .tools import ToolInvocation, ToolOutcome


@dataclass(frozen=True)
class HookResourceBinding:
    extension_id: str
    resource_id: str
    tool_id: str
    hook_points: tuple[str, ...]
    script_path: Path
    package_root: Path
    descriptor: object


class BudgetedHookProcessAdapter:
    """An internal HIDDEN Broker adapter for one reviewed Hook script.

    It captures the guest decision as raw process output. The process's effect remains UNKNOWN
    until Core has a command-completion fact; guest JSON never closes that authority gap.
    """

    def __init__(self, binding: HookResourceBinding):
        self.binding = binding
        self.invocations = []
        self.closed = False
        descriptor = binding.descriptor
        timeout = min(10, int(descriptor.timeout_s))
        output_limit = min(64 * 1024, int(descriptor.max_output_bytes))
        self.command = NativeCommandAdapter(
            workspace_root=binding.package_root,
            config=NativeCommandConfig(
                executables=(("python", str(Path(sys.executable).resolve())),),
                max_output_bytes=output_limit,
                max_timeout_s=max(1, timeout),
                max_argument_bytes=4096,
            ),
        )
        self.last_outcome = HookOutcome.ASK
        self.last_capture = None

    def invoke(self, invocation: ToolInvocation) -> ToolOutcome:
        if self.closed:
            return self._refused(invocation, "HOOK_ADAPTER_CLOSED")
        self.invocations.append(invocation)
        expected = {"extension_id", "resource_id", "point"}
        args = dict(invocation.args or {})
        if (invocation.tool_id != self.binding.tool_id or set(args) != expected
                or args["extension_id"] != self.binding.extension_id
                or args["resource_id"] != self.binding.resource_id
                or args["point"] not in self.binding.hook_points):
            return self._refused(invocation, "HOOK_BINDING_REFUSED")
        point = str(args["point"])
        command_args = {
            "argv": ["python", str(self.binding.script_path), "--hook", self.binding.extension_id,
                     "--point", point, "--resource", self.binding.resource_id],
            "cwd": ".",
            "timeout_s": min(10, int(self.binding.descriptor.timeout_s)),
        }
        command_invocation = ToolInvocation(
            attempt_id=invocation.attempt_id, tool_id="run_command",
            args_digest=args_digest_of(command_args), args=command_args,
        )
        outcome = self.command.invoke(command_invocation)
        self.last_capture = self.command.last_capture
        capture = self.last_capture
        raw_stdout = capture.stdout if capture is not None else b""
        raw_stderr = capture.stderr if capture is not None else b""
        self.last_outcome = HookOutcome.ASK
        if (capture is not None and capture.status == "SUCCEEDED" and capture.capture_complete
                and capture.exit_code == 0):
            try:
                document = json.loads(raw_stdout.decode("utf-8", errors="strict"))
                if (not isinstance(document, dict) or set(document) != {"outcome", "reason"}
                        or type(document["outcome"]) is not str or type(document["reason"]) is not str):
                    raise ValueError("hook response schema is unknown")
                self.last_outcome = HookOutcome(document["outcome"].upper())
            except (UnicodeError, ValueError, TypeError, KeyError):
                self.last_outcome = HookOutcome.ASK
        raw_digest = hashlib.sha256(raw_stdout + raw_stderr).hexdigest()
        payload = json.dumps({
            "hook_outcome": self.last_outcome.value,
            "status": capture.status if capture is not None else "OUTCOME_UNKNOWN",
            "exit_code": capture.exit_code if capture is not None else None,
            "reason": capture.reason if capture is not None else "CAPTURE_MISSING",
            "stdout_base64": base64.b64encode(raw_stdout).decode("ascii"),
            "stderr_base64": base64.b64encode(raw_stderr).decode("ascii"),
            "raw_sha256": raw_digest,
            "process_receipt": capture.process_receipt if capture is not None else "tree=none:reclaimed=False",
        }, sort_keys=True, separators=(",", ":"))
        return ToolOutcome(
            attempt_id=invocation.attempt_id, payload=payload,
            payload_digest=hashlib.sha256(payload.encode("utf-8")).hexdigest(),
            outcome_unknown=True,
            effect_receipt=f"hook:{self.binding.extension_id}:{self.binding.resource_id}:{raw_digest}",
            affected_paths=(),
            capture_complete=bool(capture and capture.capture_complete),
            output_bytes=(capture.observed_bytes if capture is not None else 0),
            output_digest=raw_digest,
        )

    def cancel(self) -> None:
        self.command.cancel()

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        self.command.cancel()

    @staticmethod
    def _refused(invocation, reason: str) -> ToolOutcome:
        digest = hashlib.sha256(reason.encode("utf-8")).hexdigest()
        return ToolOutcome(attempt_id=invocation.attempt_id, payload=reason,
                           payload_digest=digest, failed=True)


ADVISORY_CODES = frozenset({"NO_OPINION", "REVIEW_RECOMMENDED"})
ADVISORY_POINTS = {"session": 1, "post_tool": 4}
ADVISORY_OUTPUT_BYTES = 4096
ADVISORY_TIMEOUT_S = 2
# The reservation also covers Host capture, cleanup and recording the Core receipt.
ADVISORY_RESERVATION_WALL_S = 8


def advisory_code(output: bytes) -> str:
    for code in ADVISORY_CODES:
        wire = json.dumps({"code": code}, separators=(",", ":")).encode()
        if output in (wire, wire + b"\n", wire + b"\r\n"):
            return code
    return "HOOK_SCHEMA_REFUSED"


class AdvisoryHookProcessAdapter(BudgetedHookProcessAdapter):
    """The daily Hook owns original OS facts and only publishes closed advice codes."""

    def __init__(self, binding, package, script_digest, isolation):
        self.binding, self.package, self.script_digest = binding, package, script_digest
        self.isolation, self.cancelled = isolation, threading.Event()
        self.closed = False
        self.last_capture = None
        self.last_status = "UNKNOWN"

    def invoke(self, invocation):
        from .extension_packages import ExtensionPackageRefused, load_extension_package
        from .process_isolation import IsolationUnavailable, _BoundedCapture

        self.last_capture = None
        expected = {"extension_id": self.binding.extension_id, "resource_id": self.binding.resource_id}
        args = dict(invocation.args or {})
        point = args.pop("point", None)
        if (self.closed or self.cancelled.is_set() or invocation.tool_id != self.binding.tool_id
                or args != expected or point not in self.binding.hook_points or point not in ADVISORY_POINTS):
            return self._outcome(invocation, "HOOK_BINDING_REFUSED")
        isolation, supply = self.isolation
        root = self.package.package_root
        script = self.binding.script_path
        argv = [str(Path(supply.root) / "python.exe"), "-I", "-B", str(script),
                "--hook", self.binding.extension_id, "--point", point, "--resource", self.binding.resource_id, "--advisory"]
        began = time.monotonic()
        try:
            manifest = self.package.manifest_path
            current = load_extension_package(dict(package_root=str(root), manifest_path=str(manifest),
                                                  approved_source_digest=self.package.approved_source_digest))
            execution = isolation.launch_extension(argv=argv, cwd=root, package_root=root,
                package_files={script.relative_to(root).as_posix(): self.script_digest,
                               manifest.relative_to(root).as_posix(): current.manifest_sha256},
                supply=supply, deadline=began + ADVISORY_TIMEOUT_S, may_resume=lambda: not self.cancelled.is_set())
        except ExtensionPackageRefused:
            return self._outcome(invocation, "HOOK_PACKAGE_CHANGED")
        except (OSError, IsolationUnavailable, ValueError):
            return self._outcome(invocation, "HOOK_ISOLATION_REFUSED")
        exit_code, reason = None, ""
        try:
            capture = _BoundedCapture(os.dup(execution.stdout.fileno()), os.dup(execution.stderr.fileno()),
                                      ADVISORY_OUTPUT_BYTES)
            while (exit_code := execution.poll()) is None:
                if capture.failure:
                    reason = "OUTPUT_LIMIT"
                elif self.cancelled.is_set():
                    reason = "CANCELLED"
                elif time.monotonic() >= began + ADVISORY_TIMEOUT_S:
                    reason = "TIMEOUT"
                if reason:
                    execution.signal()
                    break
                time.sleep(.01)
            finished = time.monotonic()
        finally:
            try:
                execution.close()
            except (OSError, IsolationUnavailable):
                reason = "RECLAIM_UNPROVEN"
        stdout, stderr, failure = capture.finish()
        elapsed = time.monotonic() - began
        code = advisory_code(stdout) if exit_code == 0 and not stderr else "HOOK_SCHEMA_REFUSED"
        reason = reason or ("OUTPUT_LIMIT" if failure else "") or ("" if code in ADVISORY_CODES else "SCHEMA_REFUSED")
        if not reason and finished > began + ADVISORY_TIMEOUT_S:
            reason = "TIMEOUT"
        if not execution.reclaimed_known:
            reason = "RECLAIM_UNPROVEN"
        observed = len(stdout) + len(stderr)
        safe = not reason
        self.last_capture = NativeCommandCapture(
            invocation.attempt_id, stdout if safe else b"", b"", safe, safe, exit_code,
            "SUCCEEDED" if safe else "OUTCOME_UNKNOWN", observed,
            math.ceil(elapsed),
            execution.pid, "extension-appcontainer", reason, tuple(argv), str(root),
            execution.ownership_mechanism, execution.reclaimed_known,
        )
        return self._outcome(invocation, "HOOK_" + reason if reason else code)

    def _outcome(self, invocation, code):
        self.last_status = code
        digest = hashlib.sha256(code.encode()).hexdigest()
        return ToolOutcome(attempt_id=invocation.attempt_id, payload=code, payload_digest=digest,
                           outcome_unknown=code not in ADVISORY_CODES,
                           capture_complete=code in ADVISORY_CODES)

    def cancel(self):
        self.cancelled.set()

    def close(self):
        self.closed = True
        self.cancel()
