"""Native binary command capture, behind the ordinary Broker authorization path.

Executable aliases are host configuration, never low-risk authorization. Core
still decides every actual argv. No shell or inherited provider environment.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import threading
import time

from .tool_adapters import _OwnedProcessTree
from .tools import ToolInvocation, ToolOutcome
from .workspace_tool_family import _relative, resolve_in_workspace, WorkspaceEscape


@dataclass(frozen=True)
class NativeCommandConfig:
    executables: tuple[tuple[str, str], ...]
    max_output_bytes: int = 65536
    max_timeout_s: int = 120
    max_argument_bytes: int = 65536

    def __post_init__(self):
        if (type(self.max_output_bytes) is not int or not 1 <= self.max_output_bytes <= 8 << 20
            or type(self.max_timeout_s) is not int or not 1 <= self.max_timeout_s <= 300
            or type(self.max_argument_bytes) is not int or not 1 <= self.max_argument_bytes <= 1 << 20):
            raise ValueError("FINITE_COMMAND_LIMITS_REQUIRED")
        if not self.executables or len(self.executables) > 32:
            raise ValueError("HOST_EXECUTABLES_REQUIRED")
        names = set()
        for alias, executable in self.executables:
            if type(alias) is not str or not alias or alias in names or type(executable) is not str:
                raise ValueError("HOST_EXECUTABLES_REQUIRED")
            path = Path(executable)
            if not path.is_absolute() or not path.is_file():
                raise ValueError("HOST_EXECUTABLES_REQUIRED")
            names.add(alias)


@dataclass(frozen=True)
class NativeCommandCapture:
    attempt_id: str
    stdout: bytes
    stderr: bytes
    stdout_complete: bool
    stderr_complete: bool
    exit_code: int | None
    status: str
    observed_bytes: int
    wall_seconds: int
    process_id: int
    process_receipt: str
    reason: str
    execution_argv: tuple[str, ...] = ()
    execution_cwd: str = ""
    ownership_mechanism: str = ""
    reclaimed: bool = False

    @property
    def capture_complete(self):
        return self.stdout_complete and self.stderr_complete and not self.reason


def _command_environment(executables):
    # Fixed OS bootstrap keys only. PATH cannot find a workspace-supplied shim.
    value = {key: os.environ[key] for key in ("SystemRoot", "WINDIR", "TEMP", "TMP", "LANG", "LC_ALL") if key in os.environ}
    directories = sorted({str(Path(executable).parent) for _, executable in executables})
    system_root = value.get("SystemRoot")
    if system_root:
        directories.append(str(Path(system_root) / "System32"))
    value["PATH"] = os.pathsep.join(directories)
    value["PYTHONIOENCODING"] = "utf-8"
    return value


def _output_preview(raw: bytes) -> str:
    """Keep diagnostic heads and tails within the existing per-stream byte budget."""
    text = raw.decode("utf-8", errors="replace")
    display = text.encode("utf-8")
    if len(display) <= 4096:
        return text
    # Reserve the largest possible marker, then cut only at UTF-8 boundaries.
    marker = f"\n[... {len(display)} UTF-8 preview bytes omitted ...]\n"
    available = 4096 - len(marker.encode("utf-8"))
    head = display[:available // 2].decode("utf-8", errors="ignore")
    tail = display[-(available - available // 2):].decode("utf-8", errors="ignore")
    omitted = len(display) - len(head.encode("utf-8")) - len(tail.encode("utf-8"))
    return head + f"\n[... {omitted} UTF-8 preview bytes omitted ...]\n" + tail


class NativeCommandAdapter:
    def __init__(self, *, workspace_root: Path, config: NativeCommandConfig, trusted_environment_for=None):
        if not isinstance(config, NativeCommandConfig):
            raise ValueError("TRUSTED_COMMAND_CONFIG_REQUIRED")
        if trusted_environment_for is not None and not callable(trusted_environment_for):
            raise ValueError("TRUSTED_ENVIRONMENT_FACTORY_REQUIRED")
        self.workspace_root = Path(workspace_root).resolve()
        self.config = config
        self._trusted_environment_for = trusted_environment_for
        self.last_capture: NativeCommandCapture | None = None
        #: G03.4, default OFF. When set, `run_tests` executes in the staged AppContainer instead of
        #: the host tree. The argv that actually runs is recorded in `last_capture`, not the
        #: Core-approved alias, so a phase-identity comparison sees the truth and refuses.
        self.isolation: object | None = None
        #: Set by the verification dispatcher for a check that may run isolated: the Core demand
        #: identity plus the callback that asks Core to bind the concrete plan.
        self.isolation_plan: dict | None = None
        self.last_isolation_admission_id: str | None = None
        self.last_isolation_refusal: str | None = None
        self.last_isolation_writeback: dict | None = None
        self.last_isolation_binding: object | None = None
        self.last_isolation_supply_verified: bool | None = None
        self.last_isolation_identity_binding: dict | None = None
        self.isolated_only = False
        self.last_isolation_completion: dict | None = None
        self._cancel = threading.Event()
        self._lock = threading.RLock()
        self._tree = None

    @property
    def active_pid(self):
        with self._lock:
            process = self._tree._process if self._tree else None
            return process.pid if process else None

    def cancel(self):
        self._cancel.set()
        with self._lock:
            if self._tree:
                self._tree.reclaim_owned()

    def reset_cancel(self):
        with self._lock:
            if self._tree is not None:
                raise RuntimeError("COMMAND_STILL_ACTIVE")
            self._cancel.clear()

    def prepare_dispatch(self, *, attempt, invocation_id, authority_epoch, core, log):
        if self.isolated_only:
            plan = self.isolation_plan
            if not plan or plan.get("invocation_id") != invocation_id:
                raise ValueError("AUTONOMY_ISOLATION_PLAN_REQUIRED")
            plan["prepare"](core.tool_budget_binding(invocation_id)["reservation_id"])

    def _invoke_isolated(self, invocation, cwd, timeout):
        """Run the declared check in the staged container; a refusal never falls back.

        The declared argv is kept for the receipt, and the argv that actually ran is recorded in
        `last_capture.execution_argv`. They differ by design (the container runs the dedicated
        interpreter copy), and a phase-identity check that compares against Core's approved argv
        must therefore see a mismatch and refuse rather than be told the alias ran.

        Every fact in the capture is measured: the child's own PID, the directory it ran in (the
        staged copy, not the workspace), and the job's process list after termination. A cancel,
        a timeout or an output cap is `OUTCOME_UNKNOWN` — the effect may have happened.
        """
        import math

        from .process_isolation import IsolationError

        commands = invocation.args.get("commands")
        requested = [str(token) for token in (commands[0] if commands else [])]
        relative = _relative(self.workspace_root, Path(cwd))
        started = time.monotonic()
        admit = None
        plan = self.isolation_plan
        binding_factory = None if plan is None else plan.get("binding_factory")
        writeback_plan = None if plan is None else plan.get("writeback_plan")
        # R58b: the verification dispatcher applies the merge-back BEFORE Core mints the
        # check snapshot, so the isolated run must not write again.
        apply_writeback = True if plan is None else bool(plan.get("apply_writeback", True))
        if plan is not None and callable(plan.get("admit")):
            def admit(cwd, argv):  # noqa: F811 - the Core call, not a local decision
                return plan["admit"](interpreter_path=str(self.isolation.runtime_root / "python.exe"),
                                     execution_argv=list(argv), execution_cwd=str(cwd))
        options = {}
        if self.isolated_only:
            options["admitted_inputs"] = plan["admitted_inputs"]
            options["absolute_deadline"] = started + timeout
        try:
            run = self.isolation.run(self.workspace_root, [requested], relative or ".", timeout,
                                     cancel=self._cancel, max_output_bytes=self.config.max_output_bytes,
                                     admit=admit, binding_factory=binding_factory,
                                     writeback_plan=writeback_plan,
                                     apply_writeback=apply_writeback, **options)
        except IsolationError as exc:
            self.last_isolation_refusal = str(exc)
            return ToolOutcome(invocation.attempt_id, f"PROCESS_ISOLATION_REFUSED: {exc}",
                               hashlib.sha256(str(exc).encode()).hexdigest(), failed=True)
        except Exception as exc:  # noqa: BLE001 - a Core refusal is a typed no-start, not a crash
            code = getattr(exc, "code", type(exc).__name__)
            self.last_isolation_refusal = str(code)
            return ToolOutcome(invocation.attempt_id, f"PROCESS_ISOLATION_REFUSED: {code}",
                               hashlib.sha256(str(code).encode()).hexdigest(), failed=True)
        self.last_isolation_admission_id = run.receipt.get("admission_id")
        self.last_isolation_writeback = run.receipt.get("writeback")
        self.last_isolation_supply_verified = run.receipt.get("supply_verified")
        self.last_isolation_identity_binding = run.receipt.get("identity_binding")
        entries = run.receipt.get("commands") or [{}]
        executed = tuple(entries[0].get("argv") or ())
        if run.execution_error:
            reason = run.execution_error
        elif run.cancelled:
            reason = "CANCELLED"
        elif run.timed_out:
            reason = "TIMEOUT"
        elif run.output_truncated:
            reason = "OUTPUT_LIMIT"
        elif not run.reclaimed or run.survivors != 0:
            reason = "RECLAIM_UNKNOWN"
        elif run.exit_code is None:
            reason = "EXIT_UNKNOWN"
        else:
            reason = ""
        exit_code = None if reason else run.exit_code
        status = "OUTCOME_UNKNOWN" if reason else ("SUCCEEDED" if exit_code == 0 else "FAILED")
        wall = math.ceil(time.monotonic() - started)
        self.last_capture = NativeCommandCapture(
            invocation.attempt_id, run.stdout, run.stderr,
            not reason, not reason, exit_code, status,
            len(run.stdout) + len(run.stderr), wall, run.process_id,
            # `ProcessRef` records the ownership mechanism, and a Job Object is exactly what
            # owns this child; the AppContainer is an additional property carried in the receipt
            # and the payload, not a different ownership mechanism.
            "isolated:appcontainer:job", reason, executed, run.staged_cwd,
            "windows_job", run.reclaimed,
        )
        if self.isolated_only and self.last_isolation_admission_id and run.process_id:
            from datetime import datetime, timezone

            self.last_isolation_completion = dict(
                admission_id=self.last_isolation_admission_id, pid=run.process_id,
                appcontainer=True, ownership_mechanism="windows_job", reclaimed=run.reclaimed,
                survivors=run.survivors, exit_code=exit_code, execution_argv=list(executed),
                execution_cwd=run.staged_cwd, policy_digest=plan["policy_digest"],
                completed_at=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            )
        payload = json.dumps(dict(status=status, exit_code=exit_code, reason=reason,
            stdout_preview=_output_preview(run.stdout),
            stderr_preview=_output_preview(run.stderr),
            isolated=True, staging=run.receipt.get("staging"),
            survivors=run.survivors, writeback=run.receipt.get("writeback"),
            identity_binding=run.receipt.get("identity_binding"),
            supply_verified=run.receipt.get("supply_verified"),
            commands=run.receipt.get("commands")), ensure_ascii=False)
        return ToolOutcome(invocation.attempt_id, payload, hashlib.sha256(payload.encode()).hexdigest(),
            failed=status == "FAILED", outcome_unknown=bool(reason),
            effect_receipt="run_tests:isolated:" + str(len(entries)) + "commands",
            capture_complete=not reason, output_bytes=len(run.stdout) + len(run.stderr),
            output_digest=hashlib.sha256(run.stdout + run.stderr).hexdigest())

    def _arguments(self, invocation):
        args = invocation.args
        key = "commands" if invocation.tool_id == "run_tests" else "argv"
        if invocation.tool_id not in {"run_tests", "run_command"} or set(args) - {key, "cwd", "timeout_s"}:
            raise ValueError("COMMAND_ARGUMENTS_INVALID")
        argv = args.get(key)
        if key == "commands":
            if type(argv) is not list or len(argv) != 1:
                raise ValueError("ONE_CHECK_PER_INVOCATION_REQUIRED")
            argv = argv[0]
        if type(argv) is not list or not 1 <= len(argv) <= 256 or any(type(v) is not str or not v or "\x00" in v for v in argv):
            raise ValueError("COMMAND_ARGV_INVALID")
        if sum(len(v.encode("utf-8")) for v in argv) > self.config.max_argument_bytes:
            raise ValueError("COMMAND_ARGUMENT_LIMIT")
        executable = dict(self.config.executables).get(argv[0])
        if executable is None:
            executable = next((path for _, path in self.config.executables if os.path.normcase(path) == os.path.normcase(argv[0])), None)
        if executable is None:
            raise ValueError("HOST_EXECUTABLE_NOT_CONFIGURED")
        timeout = args.get("timeout_s", self.config.max_timeout_s)
        if type(timeout) is not int or not 1 <= timeout <= self.config.max_timeout_s:
            raise ValueError("COMMAND_TIMEOUT_INVALID")
        cwd = args.get("cwd", ".")
        if type(cwd) is not str:
            raise ValueError("COMMAND_CWD_INVALID")
        selected = resolve_in_workspace(self.workspace_root, cwd)
        if not selected.is_dir():
            raise ValueError("COMMAND_CWD_INVALID")
        return [str(Path(executable).resolve()), *argv[1:]], str(selected), timeout

    def invoke(self, invocation: ToolInvocation):
        self.last_capture = None
        self.last_isolation_completion = None
        if self.isolated_only:
            self.last_isolation_refusal = None
            self.last_isolation_admission_id = None
            plan = self.isolation_plan
            if (invocation.tool_id != "run_tests" or self.isolation is None or not plan
                    or not callable(plan.get("admit")) or not plan.get("admitted_inputs")):
                reason = "AUTONOMY_ISOLATION_PLAN_REQUIRED"
                self.last_isolation_refusal = reason
                return ToolOutcome(invocation.attempt_id, reason,
                                   hashlib.sha256(reason.encode()).hexdigest(), failed=True)
        try:
            argv, cwd, timeout = self._arguments(invocation)
        except (ValueError, OSError, WorkspaceEscape):
            return ToolOutcome(invocation.attempt_id, "COMMAND_ARGUMENTS_REFUSED", hashlib.sha256(b"COMMAND_ARGUMENTS_REFUSED").hexdigest(), failed=True)
        # A16 candidate (R118 pre-work): the staged container is DEMAND-ONLY. A Core isolation
        # admission exists only for a verification demand (Core `native_isolation.py::admit`
        # resolves `demand_id` and binds the demand's own `invocation_id`), and the ONLY writer
        # of `isolation_plan` is the verification dispatcher (native_verification.py), which sets
        # it BEFORE its dispatch. A run_tests dispatched without a plan is a bare model action:
        # it can never hold an admission, and an admission-less isolated ref can never match the
        # host plan Core admitted for this action -- Core would settle it UNKNOWN
        # (PROCESS_EXECUTION_BINDING_MISMATCH, measured R117 attempt 5, run.db seq 29-31). The
        # Core-admitted HOST plan (the resolved executable and workspace cwd this adapter
        # resolves identically below) is the legal route for that action, and a protected
        # projection is refused earlier by `_process_scope_guard` before any budget or start.
        if (self.isolation is not None and invocation.tool_id == "run_tests"
                and self.isolation_plan is not None):
            return self._invoke_isolated(invocation, cwd, timeout)
        started = time.monotonic()
        tree = _OwnedProcessTree()
        try:
            with self._lock:
                if self._cancel.is_set():
                    return ToolOutcome(invocation.attempt_id, "COMMAND_CANCELLED", "", outcome_unknown=True)
                self._tree = tree
                environment = (_command_environment(self.config.executables) if self._trusted_environment_for is None
                    else self._trusted_environment_for(self.config))
                if type(environment) is not dict or any(type(key) is not str or type(value) is not str
                        or "\x00" in key or "=" in key or "\x00" in value for key, value in environment.items()):
                    raise RuntimeError("TRUSTED_COMMAND_ENV_INVALID")
                tree._start(argv, cwd=cwd, env=dict(environment), require_owned=True)
            process = tree._process
            process.stdin.close()
            buffers = [bytearray(), bytearray()]
            complete = [False, False]
            observed = [0, 0]
            capture_lock = threading.Lock()
            overflow = threading.Event()
            reader_error = threading.Event()

            def read_stream(number, stream):
                try:
                    while True:
                        chunk = stream.read1(16384)
                        if not chunk:
                            complete[number] = True
                            break
                        with capture_lock:
                            observed[number] += len(chunk)
                            remaining = self.config.max_output_bytes - sum(len(v) for v in buffers)
                            buffers[number].extend(chunk[:max(0, remaining)])
                            if len(chunk) > remaining:
                                overflow.set()
                                break
                except (OSError, ValueError):
                    reader_error.set()
                finally:
                    stream.close()

            readers = [threading.Thread(target=read_stream, args=(i, stream), daemon=True) for i, stream in enumerate((process.stdout, process.stderr))]
            for reader in readers:
                reader.start()
            reason = ""
            while process.poll() is None:
                if self._cancel.wait(.01):
                    reason = "CANCELLED"
                    break
                if overflow.is_set():
                    reason = "OUTPUT_LIMIT"
                    break
                if reader_error.is_set():
                    reason = "CAPTURE_FAILED"
                    break
                if time.monotonic() - started >= timeout:
                    reason = "TIMEOUT"
                    break
            exit_code = process.poll()
            reclaimed = tree.reclaim_owned()  # Includes descendants that outlived the parent.
            for reader in readers:
                reader.join(1)
            if not reason:
                reason = "OUTPUT_LIMIT" if overflow.is_set() else "CAPTURE_FAILED" if reader_error.is_set() or any(r.is_alive() for r in readers) else ""
            if self._cancel.is_set():
                reason = "CANCELLED"
            if exit_code is None and not reason:
                reason = "EXIT_UNKNOWN"
            if not reclaimed and not reason:
                reason = "RECLAIM_UNKNOWN"
            status = "OUTCOME_UNKNOWN" if reason else "SUCCEEDED" if exit_code == 0 else "FAILED"
            import math
            self.last_capture = NativeCommandCapture(invocation.attempt_id, bytes(buffers[0]), bytes(buffers[1]),
                complete[0] and not reason, complete[1] and not reason, exit_code, status,
                sum(observed), math.ceil(time.monotonic() - started), process.pid, tree.receipt(), reason,
                tuple(argv), cwd, tree.ownership_mechanism, reclaimed)
            # Preview is presentation-only. Exact original bytes stay in last_capture.
            payload = json.dumps(dict(status=status, exit_code=exit_code, reason=reason,
                stdout_preview=_output_preview(bytes(buffers[0])),
                stderr_preview=_output_preview(bytes(buffers[1]))), ensure_ascii=False)
            return ToolOutcome(invocation.attempt_id, payload, hashlib.sha256(payload.encode()).hexdigest(),
                failed=status == "FAILED", outcome_unknown=bool(reason), effect_receipt=tree.receipt(),
                capture_complete=self.last_capture.capture_complete, output_bytes=sum(observed),
                output_digest=hashlib.sha256(bytes(buffers[0]) + bytes(buffers[1])).hexdigest())
        except (OSError, RuntimeError):
            tree.reclaim_owned()
            return ToolOutcome(invocation.attempt_id, "COMMAND_START_OR_CAPTURE_UNKNOWN", "", outcome_unknown=True)
        finally:
            tree.reclaim_owned()
            with self._lock:
                self._tree = None
