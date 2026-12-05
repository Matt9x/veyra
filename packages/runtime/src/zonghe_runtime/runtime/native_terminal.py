"""G11 -- a persistent terminal handle over the existing Native jobs, and the CLI verbs that
drive it through the same control vocabulary Electron already uses.

Plan §G11 (authoritative, `docs/superpowers/plans/2026-11-03-g01-g22-closure-plan.md`):

    G11.1 establish Windows ConPTY feasibility AND non-interactive jobs compatibility first;
           when ConPTY is unavailable, degrade explicitly to non-interactive -- never claim
           attach works.
    G11.2 bounded stdin/attach, an output cursor and process-tree reclamation; a UI/CLI user's
           input must never enter a process it does not own.
    G11.3 the CLI supports continued input, activity following and interruption, using the
           SAME steer/answer/follow_up semantics as Electron.

**The measured ConPTY result, and why it drives the design.** `probe_conpty()` does not ask
whether `CreatePseudoConsole` is exported -- it asks whether a child actually lands on the
pseudoconsole we created, by creating one at a distinctive size, starting a child that reports
its own screen-buffer size, and requiring both that report and at least one byte of pty output.
On this host (Windows 10.0.26200) every documented ctypes plumbing variant -- including the
Microsoft-sample shape, an aligned attribute list, inherited and non-inherited handles, and the
OpenConsole `conpty.dll` -- returned S_OK from `CreatePseudoConsole`, started the child, and
produced **zero** output bytes while the child reported a console that was not ours. A control
that passes a deliberately bogus HPCON is also accepted by `CreateProcessW`, so the attribute is
not being applied through this mechanism at all. That is exactly the G11.1 case: the terminal
API must return a typed `TERMINAL_CONPTY_UNAVAILABLE` and expose ONLY the non-interactive job
surface. It must not report "attached".

**What is still real and fully exercised.** The non-interactive surface is not a stub: it is
bounded stdin on a genuine owned child, a byte cursor over the captured stream, owner-bound
handles, idempotency keys, and the existing Job-Object process-tree reclamation. Those are the
properties a persistent session actually needs, and they are proven against real OS processes.

**One service, one Actor.** The registry takes an existing `NativeJobRegistry` and never builds
another; it imports nothing that can construct an Actor, a Session, a Core client or a facade.
A terminal handle is a projection over a job the run already owns -- not a second authority.

**Why the CLI verbs live here.** `native_cli.py` imports `terminal_request` from this module so
the terminal's method mapping is one table, tested once, instead of being restated in the
parser. That import is what puts this module in the qualified Runtime closure.
"""

from __future__ import annotations

import base64
import ctypes
import hashlib
import json
import os
import re
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from .native_jobs import NativeJobBinding, NativeJobRefused, NativeJobRegistry
from .tool_contracts import ArgumentSpec, ToolDescriptor, ToolEffectClass, Visibility

#: The typed refusal G11.1 requires when a real attach cannot be established. It is a code,
#: not a sentence: a caller can branch on it, and a report can quote it exactly.
CONPTY_UNAVAILABLE = "TERMINAL_CONPTY_UNAVAILABLE"
#: Review F5: a failure INSIDE our ctypes plumbing is not a statement about the
#: host. Kept distinct so a broken probe can never be reported as "no ConPTY".
CONPTY_PLUMBING_UNVERIFIED = "TERMINAL_CONPTY_PLUMBING_UNVERIFIED"

#: The two surfaces a caller may ask for. Only `model` is redacted, and only `user` carries
#: raw bytes -- so a secret-shaped line cannot reach a model by accident of a shared accessor.
SURFACE_USER = "user"
SURFACE_MODEL = "model"
_SURFACES = (SURFACE_USER, SURFACE_MODEL)

TERMINAL_TOOL_ID = "terminal_io"


class TerminalRefused(ValueError):
    """A bounded, typed refusal. The code is the contract; the message is for a human."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(code if not detail else "%s: %s" % (code, detail))
        self.code = code
        self.detail = detail


# ======================================================================================
# 1. Feasibility (G11.1) -- measured, cached, and honest about what it measured
# ======================================================================================


@dataclass(frozen=True)
class ConPtyProbe:
    """What the probe measured. `available` is only True when a child really attached."""

    available: bool
    code: str
    mechanism: str
    detail: str
    child_console: dict | None = None
    output_bytes: int = 0

    def as_dict(self) -> dict:
        return {
            "available": self.available,
            "code": self.code,
            "mechanism": self.mechanism,
            "detail": self.detail,
            "child_console": self.child_console,
            "output_bytes": self.output_bytes,
        }


_PROBE: ConPtyProbe | None = None
_PROBE_LOCK = threading.Lock()

#: A size no default console uses, so "the child reports our size" is real evidence.
_PROBE_COLS, _PROBE_ROWS = 91, 37

_PROBE_CHILD = r"""
import ctypes, json, sys, time

class COORD(ctypes.Structure):
    _fields_ = [("X", ctypes.c_short), ("Y", ctypes.c_short)]
class SMALL_RECT(ctypes.Structure):
    _fields_ = [("Left", ctypes.c_short), ("Top", ctypes.c_short),
                ("Right", ctypes.c_short), ("Bottom", ctypes.c_short)]
class CSBI(ctypes.Structure):
    _fields_ = [("dwSize", COORD), ("dwCursorPosition", COORD), ("wAttributes", ctypes.c_ushort),
                ("srWindow", SMALL_RECT), ("dwMaximumWindowSize", COORD)]

k = ctypes.windll.kernel32
handle = k.GetStdHandle(-11)
info = CSBI()
ok = k.GetConsoleScreenBufferInfo(handle, ctypes.byref(info))
for index in range(8):
    sys.stdout.write("PROBE-TICK %d\n" % index)
    sys.stdout.flush()
    time.sleep(0.05)
open(r"__MARKER__", "w").write(json.dumps(
    {"ok": bool(ok), "x": info.dwSize.X, "y": info.dwSize.Y}))
"""


def _probe_once() -> ConPtyProbe:
    """Create a pty, start a child on it, and require the child's console to be OURS."""
    if os.name != "nt":
        return ConPtyProbe(False, CONPTY_UNAVAILABLE, "none", "not a Windows host")
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    except OSError as exc:
        return ConPtyProbe(False, CONPTY_UNAVAILABLE, "none", "kernel32 unavailable: %s" % exc)
    for name in ("CreatePseudoConsole", "ResizePseudoConsole", "ClosePseudoConsole"):
        if not hasattr(kernel32, name):
            return ConPtyProbe(False, CONPTY_UNAVAILABLE, "none", "%s is not exported" % name)
    from ctypes import wintypes

    class COORD(ctypes.Structure):
        _fields_ = [("X", ctypes.c_short), ("Y", ctypes.c_short)]

    class SECURITY_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("nLength", wintypes.DWORD), ("lpSecurityDescriptor", wintypes.LPVOID),
                    ("bInheritHandle", wintypes.BOOL)]

    class STARTUPINFOW(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD), ("lpReserved", wintypes.LPWSTR),
                    ("lpDesktop", wintypes.LPWSTR), ("lpTitle", wintypes.LPWSTR),
                    ("dwX", wintypes.DWORD), ("dwY", wintypes.DWORD),
                    ("dwXSize", wintypes.DWORD), ("dwYSize", wintypes.DWORD),
                    ("dwXCountChars", wintypes.DWORD), ("dwYCountChars", wintypes.DWORD),
                    ("dwFillAttribute", wintypes.DWORD), ("dwFlags", wintypes.DWORD),
                    ("wShowWindow", wintypes.WORD), ("cbReserved2", wintypes.WORD),
                    ("lpReserved2", ctypes.POINTER(ctypes.c_byte)),
                    ("hStdInput", wintypes.HANDLE), ("hStdOutput", wintypes.HANDLE),
                    ("hStdError", wintypes.HANDLE)]

    class STARTUPINFOEXW(ctypes.Structure):
        _fields_ = [("StartupInfo", STARTUPINFOW), ("lpAttributeList", wintypes.LPVOID)]

    class PROCESS_INFORMATION(ctypes.Structure):
        _fields_ = [("hProcess", wintypes.HANDLE), ("hThread", wintypes.HANDLE),
                    ("dwProcessId", wintypes.DWORD), ("dwThreadId", wintypes.DWORD)]

    kernel32.CreatePseudoConsole.argtypes = [COORD, wintypes.HANDLE, wintypes.HANDLE,
                                             wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    kernel32.CreatePseudoConsole.restype = ctypes.c_long
    kernel32.CreatePipe.argtypes = [ctypes.POINTER(wintypes.HANDLE),
                                    ctypes.POINTER(wintypes.HANDLE),
                                    ctypes.POINTER(SECURITY_ATTRIBUTES), wintypes.DWORD]
    kernel32.CreateProcessW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.LPVOID,
                                        wintypes.LPVOID, wintypes.BOOL, wintypes.DWORD,
                                        wintypes.LPVOID, wintypes.LPCWSTR,
                                        ctypes.POINTER(STARTUPINFOEXW),
                                        ctypes.POINTER(PROCESS_INFORMATION)]
    kernel32.CreateProcessW.restype = wintypes.BOOL
    kernel32.InitializeProcThreadAttributeList.argtypes = [wintypes.LPVOID, wintypes.DWORD,
                                                           wintypes.DWORD,
                                                           ctypes.POINTER(ctypes.c_size_t)]
    kernel32.UpdateProcThreadAttribute.argtypes = [wintypes.LPVOID, wintypes.DWORD,
                                                   ctypes.c_size_t, wintypes.LPVOID,
                                                   ctypes.c_size_t, wintypes.LPVOID,
                                                   wintypes.LPVOID]
    kernel32.ReadFile.argtypes = [wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD,
                                  ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID]
    kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel32.ClosePseudoConsole.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

    attribute_pseudoconsole = 0x00020016
    extended_startupinfo_present = 0x00080000
    workspace = Path(tempfile.mkdtemp(prefix="zonghe-conpty-probe-"))
    marker = workspace / "console.json"
    script = workspace / "probe-child.py"
    script.write_text(_PROBE_CHILD.replace("__MARKER__", str(marker).replace("\\", "\\\\")),
                      encoding="utf-8")
    sa = SECURITY_ATTRIBUTES(ctypes.sizeof(SECURITY_ATTRIBUTES), None, True)
    in_r, in_w = wintypes.HANDLE(), wintypes.HANDLE()
    out_r, out_w = wintypes.HANDLE(), wintypes.HANDLE()
    kernel32.CreatePipe(ctypes.byref(in_r), ctypes.byref(in_w), ctypes.byref(sa), 0)
    kernel32.CreatePipe(ctypes.byref(out_r), ctypes.byref(out_w), ctypes.byref(sa), 0)
    pseudoconsole = wintypes.HANDLE()
    hresult = kernel32.CreatePseudoConsole(COORD(_PROBE_COLS, _PROBE_ROWS), in_r, out_w, 0,
                                           ctypes.byref(pseudoconsole))
    if hresult != 0:
        return ConPtyProbe(False, CONPTY_UNAVAILABLE, "CreatePseudoConsole",
                           "CreatePseudoConsole failed with hresult 0x%08X" % (hresult & 0xFFFFFFFF))
    process = PROCESS_INFORMATION()
    try:
        kernel32.CloseHandle(in_r)
        kernel32.CloseHandle(out_w)
        size = ctypes.c_size_t(0)
        kernel32.InitializeProcThreadAttributeList(None, 1, 0, ctypes.byref(size))
        storage = ctypes.create_string_buffer(size.value)
        attributes = ctypes.cast(storage, wintypes.LPVOID)
        # Review F5: an unchecked attribute list is exactly how a broken plumbing
        # path gets misreported as "the host has no ConPTY". Check both calls and
        # name the failure as PLUMBING, not as a host capability verdict.
        initialized = kernel32.InitializeProcThreadAttributeList(attributes, 1, 0, ctypes.byref(size))
        if not initialized:
            return ConPtyProbe(False, CONPTY_PLUMBING_UNVERIFIED, "InitializeProcThreadAttributeList",
                               "attribute list init failed: %d" % ctypes.get_last_error())
        handle_value = ctypes.c_void_p(pseudoconsole.value)
        updated = kernel32.UpdateProcThreadAttribute(attributes, 0, attribute_pseudoconsole,
                                                     ctypes.byref(handle_value),
                                                     ctypes.sizeof(handle_value), None, None)
        if not updated:
            return ConPtyProbe(False, CONPTY_PLUMBING_UNVERIFIED, "UpdateProcThreadAttribute",
                               "attribute update failed: %d" % ctypes.get_last_error())
        startup = STARTUPINFOEXW()
        startup.StartupInfo.cb = ctypes.sizeof(STARTUPINFOEXW)
        startup.lpAttributeList = attributes
        command = ctypes.create_unicode_buffer('"%s" -I "%s"' % (sys.executable, script))
        created = kernel32.CreateProcessW(None, command, None, None, True,
                                          extended_startupinfo_present, None, None,
                                          ctypes.byref(startup), ctypes.byref(process))
        if not created:
            return ConPtyProbe(False, CONPTY_UNAVAILABLE, "CreateProcessW",
                               "CreateProcessW failed: %d" % ctypes.get_last_error())
        chunks: list[bytes] = []

        def read() -> None:
            buffer = ctypes.create_string_buffer(8192)
            got = wintypes.DWORD()
            while True:
                if not kernel32.ReadFile(out_r, buffer, 8192, ctypes.byref(got), None):
                    return
                if got.value == 0:
                    return
                chunks.append(buffer.raw[:got.value])

        reader = threading.Thread(target=read, daemon=True)
        reader.start()
        written = wintypes.DWORD()
        kernel32.WriteFile(in_w, b"probe-input\r\n", 13, ctypes.byref(written), None)
        deadline = time.monotonic() + 4.0
        while time.monotonic() < deadline and not marker.exists():
            time.sleep(0.05)
        time.sleep(0.2)
        child_console = None
        if marker.exists():
            try:
                child_console = json.loads(marker.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                child_console = None
        output_bytes = sum(len(chunk) for chunk in chunks)
        attached = bool(child_console and child_console.get("ok")
                        and child_console.get("x") == _PROBE_COLS
                        and child_console.get("y") == _PROBE_ROWS)
        if attached and output_bytes:
            return ConPtyProbe(True, "", "CreatePseudoConsole",
                               "child attached at %dx%d and pty output flowed"
                               % (_PROBE_COLS, _PROBE_ROWS), child_console, output_bytes)
        if attached and not output_bytes:
            detail = "child reports our %dx%d console but no pty bytes reached the pipe" % (
                _PROBE_COLS, _PROBE_ROWS)
        elif child_console:
            detail = ("child reported console %sx%s, not the requested %dx%d -- the "
                      "pseudoconsole attribute was not applied"
                      % (child_console.get("x"), child_console.get("y"),
                         _PROBE_COLS, _PROBE_ROWS))
        else:
            detail = "child never reported its console; attach is unproven"
        return ConPtyProbe(False, CONPTY_UNAVAILABLE, "CreatePseudoConsole", detail,
                           child_console, output_bytes)
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        return ConPtyProbe(False, CONPTY_UNAVAILABLE, "CreatePseudoConsole",
                           "probe raised %s" % type(exc).__name__)
    finally:
        try:
            if process.hProcess:
                kernel32.TerminateProcess(process.hProcess, 1)
                kernel32.CloseHandle(process.hProcess)
            if process.hThread:
                kernel32.CloseHandle(process.hThread)
        except (OSError, AttributeError):
            pass
        try:
            kernel32.ClosePseudoConsole(pseudoconsole)
        except (OSError, AttributeError):
            pass
        for handle in (in_w, out_r):
            try:
                kernel32.CloseHandle(handle)
            except (OSError, AttributeError):
                pass
        for path in (marker, script):
            try:
                path.unlink()
            except OSError:
                pass
        try:
            workspace.rmdir()
        except OSError:
            pass


def probe_conpty() -> ConPtyProbe:
    """The process-wide probe result. Cached: it starts a child, so it is measured once."""
    global _PROBE
    with _PROBE_LOCK:
        if _PROBE is None:
            _PROBE = _probe_once()
        return _PROBE


def reset_probe_cache() -> None:
    """Test-only: forget the cached measurement so a fresh probe can run."""
    global _PROBE
    with _PROBE_LOCK:
        _PROBE = None


# ======================================================================================
# 2. Redaction (never copy a credential prompt or a secret-shaped line into the model)
# ======================================================================================

#: `[ \t]*` and NOT `\s*` on the separator: a newline is a line boundary, and a `\s*` here
#: would let `Password:\nnext` be read as the pair ("Password", "next") -- redacting an ordinary
#: word on the following line. The value itself is the rest of THAT line, minus an optional
#: scheme word (`Authorization: Bearer <value>` must drop the value, not just the word "Bearer").
_SECRET_VALUE = re.compile(
    r"(?i)\b(api[_-]?key|apikey|secret|token|password|passwd|pwd|authorization|bearer|"
    r"access[_-]?key|private[_-]?key)\b[ \t]*[:=][ \t]*"
    r"(?:(?:bearer|basic|token|digest)\s+)?(\S+)")
_SECRET_SHAPES = (
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"(?i)\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"(?i)\bsk-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"(?i)\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
)
_PRIVATE_KEY_BLOCK = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
                                re.DOTALL)
_CREDENTIAL_PROMPT = re.compile(
    r"(?i)^\s*(?:\[[^\]]*\]\s*)?(?:enter\s+|input\s+|please\s+)?"
    r"(?:password|passphrase|passcode|token|api\s*key|secret|pin)\s*(?:for\s+[^:]*)?\s*[:?]\s*$")
REDACTION_MARKER = "[REDACTED:SECRET]"
PROMPT_MARKER = "[REDACTED:CREDENTIAL_PROMPT]"


def redact_for_model(text: str) -> tuple[str, int]:
    """Replace secret-shaped values and credential prompts. Returns (clean_text, count).

    The label survives and the value does not, so a reader still learns *that* a credential was
    present without learning what it was. A credential *prompt* is replaced whole: forwarding
    the prompt is what invites a model to answer it.
    """
    if not isinstance(text, str):
        raise TerminalRefused("TERMINAL_TEXT_REQUIRED")
    count = 0
    cleaned = _PRIVATE_KEY_BLOCK.sub(lambda match: REDACTION_MARKER, text)
    count += len(_PRIVATE_KEY_BLOCK.findall(text))

    def value(match: re.Match) -> str:
        nonlocal count
        count += 1
        return match.group(1) + ": " + REDACTION_MARKER

    cleaned = _SECRET_VALUE.sub(value, cleaned)
    for pattern in _SECRET_SHAPES:
        cleaned, replaced = pattern.subn(REDACTION_MARKER, cleaned)
        count += replaced
    lines = []
    for line in cleaned.splitlines(keepends=True):
        stripped = line.rstrip("\r\n")
        if _CREDENTIAL_PROMPT.match(stripped):
            count += 1
            lines.append(PROMPT_MARKER + line[len(stripped):])
        else:
            lines.append(line)
    return "".join(lines), count


# ======================================================================================
# 3. The terminal handle
# ======================================================================================


@dataclass(frozen=True)
class TerminalConfig:
    """Finite bounds. Every one of them is a refusal, never a silent truncation."""

    max_input_bytes: int = 4096
    max_input_bytes_total: int = 1 << 20
    max_input_calls: int = 64
    max_input_calls_per_window: int = 8
    rate_window_s: float = 1.0
    max_output_page_bytes: int = 8192
    max_terminals: int = 3
    input_timeout_s: float = 5.0

    def __post_init__(self) -> None:
        if (type(self.max_input_bytes) is not int or not 1 <= self.max_input_bytes <= 65536
                or type(self.max_input_bytes_total) is not int
                or not self.max_input_bytes <= self.max_input_bytes_total <= 1 << 24
                or type(self.max_input_calls) is not int or not 1 <= self.max_input_calls <= 4096
                or type(self.max_input_calls_per_window) is not int
                or not 1 <= self.max_input_calls_per_window <= self.max_input_calls
                or type(self.rate_window_s) not in (int, float)
                or not 0.05 <= float(self.rate_window_s) <= 60.0
                or type(self.max_output_page_bytes) is not int
                or not 1 <= self.max_output_page_bytes <= 65536
                or type(self.max_terminals) is not int or not 1 <= self.max_terminals <= 8
                or type(self.input_timeout_s) not in (int, float)
                or not 0.1 <= float(self.input_timeout_s) <= 60.0):
            raise TerminalRefused("FINITE_TERMINAL_LIMITS_REQUIRED")


@dataclass
class _Terminal:
    terminal_id: str
    job_id: str
    task_id: str
    run_id: str
    owner: str
    invocation_id: str
    isolation_contract: str
    budget_bytes: int
    interactive: bool
    cursor: int = 0
    input_bytes: int = 0
    input_calls: int = 0
    window_started: float = 0.0
    window_calls: int = 0
    receipts: dict = field(default_factory=dict)
    closed: bool = False
    close_receipt: dict | None = None


class NativeTerminalRegistry:
    """A terminal surface over ONE existing `NativeJobRegistry`.

    The constructor refuses anything else, and the instance keeps the exact object it was
    given. That is the "no second Actor" property made structural: there is no code path here
    that can build a job registry, a session, a Core client or a facade.
    """

    def __init__(self, *, registry: NativeJobRegistry, config: TerminalConfig | None = None,
                 conpty: ConPtyProbe | None = None) -> None:
        if not isinstance(registry, NativeJobRegistry):
            raise TerminalRefused("TRUSTED_JOB_REGISTRY_REQUIRED")
        if config is not None and not isinstance(config, TerminalConfig):
            raise TerminalRefused("TRUSTED_TERMINAL_CONFIG_REQUIRED")
        self.registry = registry
        self.config = config if config is not None else TerminalConfig()
        self.conpty = conpty if conpty is not None else probe_conpty()
        if not isinstance(self.conpty, ConPtyProbe):
            raise TerminalRefused("TRUSTED_CONPTY_PROBE_REQUIRED")
        self.terminals: dict[str, _Terminal] = {}
        self.lock = threading.RLock()

    # -- capability surface ------------------------------------------------------------

    def capabilities(self) -> dict:
        """What this host can actually offer. The unavailable case names its code."""
        value = {
            "attach": bool(self.conpty.available),
            "mode": "INTERACTIVE" if self.conpty.available else "NON_INTERACTIVE",
            "surfaces": [SURFACE_USER, SURFACE_MODEL],
            "verbs": list(TERMINAL_VERBS),
        }
        if not self.conpty.available:
            value["code"] = CONPTY_UNAVAILABLE
            value["detail"] = self.conpty.detail
        return value

    # -- handles -----------------------------------------------------------------------

    def _owned(self, terminal_id: str) -> _Terminal:
        if type(terminal_id) is not str or terminal_id not in self.terminals:
            raise TerminalRefused("TERMINAL_HANDLE_UNKNOWN")
        return self.terminals[terminal_id]

    def _check_owner(self, terminal: _Terminal, owner: str) -> None:
        if type(owner) is not str or not owner or owner != owner.strip():
            raise TerminalRefused("TERMINAL_OWNER_REQUIRED")
        if owner != terminal.owner:
            raise TerminalRefused("TERMINAL_HANDLE_FOREIGN_OWNER")
        if terminal.run_id != self.registry.run_id:
            raise TerminalRefused("TERMINAL_HANDLE_FOREIGN_RUN")

    def open_terminal(self, *, binding: NativeJobBinding, arguments: dict, task_id: str,
                      owner: str, attach: bool = False,
                      isolation_contract: str = "owned_process_tree",
                      budget_bytes: int | None = None) -> dict:
        """Bind (task, run, owner, invocation) to a job and return the handle receipt.

        `attach=True` is refused with `TERMINAL_CONPTY_UNAVAILABLE` when the measured probe
        says attach is not real. It never degrades silently: the caller asked for a pty and is
        told it does not have one.
        """
        self.registry._owner()
        if not isinstance(binding, NativeJobBinding):
            raise TerminalRefused("TRUSTED_JOB_BINDING_REQUIRED")
        if type(task_id) is not str or not task_id or task_id != task_id.strip():
            raise TerminalRefused("TERMINAL_TASK_REQUIRED")
        if type(owner) is not str or not owner or owner != owner.strip():
            raise TerminalRefused("TERMINAL_OWNER_REQUIRED")
        if type(isolation_contract) is not str or not isolation_contract:
            raise TerminalRefused("TERMINAL_ISOLATION_CONTRACT_REQUIRED")
        if binding.run_id != self.registry.run_id:
            raise TerminalRefused("TERMINAL_HANDLE_FOREIGN_RUN")
        if type(attach) is not bool:
            raise TerminalRefused("TERMINAL_ATTACH_INVALID")
        if budget_bytes is not None and (type(budget_bytes) is not int
                                         or not 1 <= budget_bytes <= self.config.max_input_bytes_total):
            raise TerminalRefused("FINITE_TERMINAL_BUDGET_REQUIRED")
        if attach and not self.conpty.available:
            raise TerminalRefused(CONPTY_UNAVAILABLE, self.conpty.detail)
        if not self.registry.config.interactive_stdin:
            raise TerminalRefused("TERMINAL_STDIN_NOT_ENABLED",
                                  "NativeJobConfig.interactive_stdin is False")
        terminal_id = "term-" + hashlib.sha256(
            (binding.run_id + ":" + binding.invocation_id).encode()).hexdigest()[:24]
        with self.lock:
            existing = self.terminals.get(terminal_id)
            if existing is not None:
                self._check_owner(existing, owner)
                return self._receipt(existing)
            if len(self.terminals) >= self.config.max_terminals:
                raise TerminalRefused("TERMINAL_LIMIT")
        record = self.registry.start(binding, arguments)
        with self.lock:
            terminal = _Terminal(
                terminal_id=terminal_id, job_id=record["job_id"], task_id=task_id,
                run_id=binding.run_id, owner=owner, invocation_id=binding.invocation_id,
                isolation_contract=isolation_contract,
                budget_bytes=(self.config.max_input_bytes_total if budget_bytes is None
                              else budget_bytes),
                interactive=bool(attach and self.conpty.available),
                window_started=time.monotonic())
            self.terminals[terminal_id] = terminal
            return self._receipt(terminal)

    def _receipt(self, terminal: _Terminal) -> dict:
        record = self._job_record(terminal)
        value = {
            "terminal_id": terminal.terminal_id,
            "job_id": terminal.job_id,
            "task_id": terminal.task_id,
            "run_id": terminal.run_id,
            "owner": terminal.owner,
            "invocation_id": terminal.invocation_id,
            "isolation_contract": terminal.isolation_contract,
            "budget_bytes": terminal.budget_bytes,
            "mode": "INTERACTIVE" if terminal.interactive else "NON_INTERACTIVE",
            "cursor": terminal.cursor,
            "closed": terminal.closed,
        }
        if record is not None:
            value["job_state"] = record.get("state")
            value["captured_bytes"] = record.get("observed_bytes", 0)
        if not self.conpty.available:
            value["attach_code"] = CONPTY_UNAVAILABLE
        return value

    def _job_record(self, terminal: _Terminal) -> dict | None:
        try:
            return self.registry.output(terminal.job_id, offset=0, max_bytes=1)
        except NativeJobRefused:
            return None

    # -- input -------------------------------------------------------------------------

    def input(self, terminal_id: str, data: bytes, *, owner: str,
              idempotency_key: str) -> dict:
        """Bounded stdin. Owner-bound, size- and rate-capped, and idempotent by key."""
        self.registry._owner()
        terminal = self._owned(terminal_id)
        self._check_owner(terminal, owner)
        if terminal.closed:
            raise TerminalRefused("TERMINAL_HANDLE_CLOSED")
        if type(data) is not bytes or not data:
            raise TerminalRefused("TERMINAL_INPUT_INVALID")
        if type(idempotency_key) is not str or not idempotency_key or idempotency_key != idempotency_key.strip():
            raise TerminalRefused("TERMINAL_IDEMPOTENCY_KEY_REQUIRED")
        with self.lock:
            if idempotency_key in terminal.receipts:
                return {**terminal.receipts[idempotency_key], "duplicate": True}
            if len(data) > self.config.max_input_bytes:
                raise TerminalRefused("TERMINAL_INPUT_BYTES_EXCEEDED")
            if terminal.input_bytes + len(data) > min(terminal.budget_bytes,
                                                      self.config.max_input_bytes_total):
                raise TerminalRefused("TERMINAL_INPUT_TOTAL_EXCEEDED")
            if terminal.input_calls >= self.config.max_input_calls:
                raise TerminalRefused("TERMINAL_INPUT_CALLS_EXCEEDED")
            now = time.monotonic()
            if now - terminal.window_started >= self.config.rate_window_s:
                terminal.window_started = now
                terminal.window_calls = 0
            if terminal.window_calls >= self.config.max_input_calls_per_window:
                raise TerminalRefused("TERMINAL_INPUT_RATE_EXCEEDED")
            job = self.registry._owned(terminal.job_id)
            if job.terminal_reported:
                raise TerminalRefused("TERMINAL_JOB_ENDED")
            # The registry's own writer thread performs the write and this call waits at most
            # `input_timeout_s`. A stuck child is reported as OUTCOME_UNKNOWN -- never as
            # "delivered" -- and a full request queue is a backlog refusal, not a silent drop.
            try:
                self.registry.write_input(terminal.job_id, data,
                                          timeout_s=self.config.input_timeout_s)
            except NativeJobRefused as exc:
                code = str(exc)
                raise TerminalRefused({
                    "JOB_STDIN_CLOSED": "TERMINAL_JOB_ENDED",
                    "JOB_STDIN_OUTCOME_UNKNOWN": "TERMINAL_INPUT_OUTCOME_UNKNOWN",
                    "JOB_STDIN_BACKLOG": "TERMINAL_INPUT_BACKLOG",
                    "JOB_STDIN_NOT_ENABLED": "TERMINAL_STDIN_NOT_ENABLED",
                }.get(code, "TERMINAL_INPUT_REFUSED"), code) from None
            terminal.input_bytes += len(data)
            terminal.input_calls += 1
            terminal.window_calls += 1
            receipt = {
                "terminal_id": terminal.terminal_id,
                "job_id": terminal.job_id,
                "bytes": len(data),
                "digest": hashlib.sha256(data).hexdigest(),
                "input_bytes": terminal.input_bytes,
                "input_calls": terminal.input_calls,
                "idempotency_key": idempotency_key,
                "duplicate": False,
            }
            terminal.receipts[idempotency_key] = dict(receipt)
            return receipt

    # -- output ------------------------------------------------------------------------

    def output(self, terminal_id: str, *, owner: str, cursor: int = 0,
               max_bytes: int = 4096, surface: str = SURFACE_USER) -> dict:
        """A byte cursor over the captured stream: no skip, no duplicate, out-of-range refused.

        `surface="model"` is the ONLY model-visible accessor, and it never returns raw bytes:
        the page is redacted and the base64 form is withheld, so a secret-shaped line cannot be
        recovered from the same receipt.
        """
        self.registry._owner()
        terminal = self._owned(terminal_id)
        self._check_owner(terminal, owner)
        if terminal.closed:
            raise TerminalRefused("TERMINAL_HANDLE_CLOSED")
        if surface not in _SURFACES:
            raise TerminalRefused("TERMINAL_SURFACE_INVALID")
        if type(cursor) is not int or cursor < 0:
            raise TerminalRefused("TERMINAL_CURSOR_INVALID")
        if type(max_bytes) is not int or not 1 <= max_bytes <= min(
                8192, self.config.max_output_page_bytes):
            raise TerminalRefused("FINITE_TERMINAL_OUTPUT_PAGE")
        record = self.registry.output(terminal.job_id, offset=0, max_bytes=1)
        raw = self._stdout_bytes(terminal.job_id)
        if cursor > len(raw):
            raise TerminalRefused("TERMINAL_CURSOR_OUT_OF_RANGE",
                                  "cursor %d beyond captured %d" % (cursor, len(raw)))
        page = raw[cursor:cursor + max_bytes]
        next_cursor = cursor + len(page)
        # Review F3: a secret or a `Password:` prompt straddling the page boundary
        # would escape a per-page regex. Widen the text handed to the redactor by one
        # trailing line (never widening the returned bytes or the cursor).
        more = next_cursor < len(raw)
        redaction_tail = raw[next_cursor:].split(b"\n", 1)[0][:512] if more else b""
        value = {
            "terminal_id": terminal.terminal_id,
            "cursor": cursor,
            "next_cursor": next_cursor,
            "bytes": len(page),
            "captured_bytes": len(raw),
            "more": more,
            "eof": bool(record.get("state") in ("EXITED", "KILLED", "UNKNOWN")) and not more,
            "job_state": record.get("state"),
            "surface": surface,
        }
        text = page.decode("utf-8", "replace")
        if surface == SURFACE_MODEL:
            # Redact over page + trailing line, then keep only the page's own span, so
            # a boundary-straddling secret is detected without leaking the look-ahead.
            window = text + redaction_tail.decode("utf-8", "replace")
            cleaned_window, redactions = redact_for_model(window)
            cleaned = cleaned_window[:len(cleaned_window) - len(redaction_tail.decode("utf-8", "replace"))]                 if redaction_tail else cleaned_window
            value["text"] = cleaned
            value["redactions"] = redactions
            value["base64"] = None
        else:
            value["text"] = text
            value["base64"] = base64.b64encode(page).decode("ascii")
        terminal.cursor = next_cursor
        return value

    def _stdout_bytes(self, job_id: str) -> bytes:
        job = self.registry._owned(job_id)
        self.registry._refresh(job)
        return bytes(job.buffers[0])

    # -- resize ------------------------------------------------------------------------

    def resize(self, terminal_id: str, *, owner: str, rows: int, cols: int) -> dict:
        """Resize is only meaningful on a real pty; without one it is a typed refusal."""
        self.registry._owner()
        terminal = self._owned(terminal_id)
        self._check_owner(terminal, owner)
        if terminal.closed:
            raise TerminalRefused("TERMINAL_HANDLE_CLOSED")
        if not self.conpty.available or not terminal.interactive:
            raise TerminalRefused(CONPTY_UNAVAILABLE, self.conpty.detail)
        if type(rows) is not int or type(cols) is not int or not 1 <= rows <= 200 or not 1 <= cols <= 500:
            raise TerminalRefused("TERMINAL_RESIZE_INVALID")
        # Review F6: no ResizePseudoConsole call is made anywhere in this module, so
        # reporting an applied resize would be a false claim. Refuse until a real
        # pty path exists.
        raise TerminalRefused("TERMINAL_RESIZE_UNSUPPORTED",
                              "no ResizePseudoConsole path is implemented")

    # -- close -------------------------------------------------------------------------

    def close(self, terminal_id: str, *, owner: str, idempotency_key: str) -> dict:
        """Reclaim the whole owned tree. A duplicate close with the same key is the same receipt."""
        self.registry._owner()
        terminal = self._owned(terminal_id)
        self._check_owner(terminal, owner)
        if type(idempotency_key) is not str or not idempotency_key or idempotency_key != idempotency_key.strip():
            raise TerminalRefused("TERMINAL_IDEMPOTENCY_KEY_REQUIRED")
        with self.lock:
            if terminal.close_receipt is not None:
                if terminal.close_receipt["idempotency_key"] == idempotency_key:
                    return {**terminal.close_receipt, "duplicate": True}
                raise TerminalRefused("TERMINAL_HANDLE_CLOSED")
        try:
            record = self.registry.kill(terminal.job_id)
        except NativeJobRefused:
            record = self.registry._record(self.registry._owned(terminal.job_id))
        with self.lock:
            terminal.closed = True
            job = self.registry._owned(terminal.job_id)
            receipt = {
                "terminal_id": terminal.terminal_id,
                "job_id": terminal.job_id,
                "job_state": record.get("state"),
                "reclaimed": bool(job.tree.reclaimed_known),
                "ownership_mechanism": job.tree.ownership_mechanism,
                "process_id": job.tree._process.pid if job.tree._process is not None else 0,
                "idempotency_key": idempotency_key,
                "duplicate": False,
            }
            terminal.close_receipt = dict(receipt)
            return receipt

    def shutdown(self) -> None:
        """Close every handle this registry still holds. Never leaves a tree behind."""
        self.registry._owner()
        for terminal in list(self.terminals.values()):
            if terminal.closed:
                continue
            try:
                self.close(terminal.terminal_id, owner=terminal.owner,
                           idempotency_key="shutdown:" + terminal.terminal_id)
            except (TerminalRefused, NativeJobRefused):
                continue


# ======================================================================================
# 4. The CLI mapping -- one Host method, the handle-level vocabulary
# ======================================================================================

#: Every terminal verb the CLI offers. G11's first wiring mapped `send`/`follow`/`interrupt`
#: onto the SESSION-level `submitMessage`/`timeline`/`control` methods, because the terminal
#: was unreachable in production and adding a field to the frozen submitMessage payload was
#: the B6 trap. The B5 Host decision (`jobs.interactive_stdin`) made the handle surface real,
#: so the verbs now travel as ONE dedicated method, `workbench.terminalOperation`, whose
#: payload keys that method's own SCHEMAS entry admits: the verbs address the session's
#: terminal HANDLE (opened by `open`), not the message box. `open` carries the bounded argv;
#: the Host validates the executable against the jobs allowlist before anything starts.
TERMINAL_VERBS = ("open", "send", "follow", "interrupt")


def terminal_request(action: str, *, content: str = "", cursor: int = 0,
                     limit: int = 1000, argv: tuple[str, ...] | list[str] = ()) -> dict:
    """Map one CLI terminal verb onto `workbench.terminalOperation`, or refuse before the wire.

    The mapping is deliberately literal so a test can pin it:

        open       -> {"action": "open",       "argv": [...]}
        send       -> {"action": "send",       "content": <the input line>}
        follow     -> {"action": "follow",     "cursor": <byte cursor>, "limit": <bounded page>}
        interrupt  -> {"action": "interrupt"}

    One method, one schema: the SCHEMAS entry for `workbench.terminalOperation` admits exactly
    these keys, so a mistaken argv is refused here and never crosses the wire. The HOST owns
    the handle identity (`NativeTerminalRegistry`, resolved per active session) -- a renderer
    or CLI never names one; `terminalId` stays a Host-side selector the facade may use when
    more than one handle exists.
    """
    if action not in TERMINAL_VERBS:
        raise TerminalRefused("TERMINAL_VERB_UNKNOWN")
    if action == "open":
        if type(argv) not in (tuple, list) or not argv:
            raise TerminalRefused("TERMINAL_ARGV_REQUIRED")
        if any(type(item) is not str or not item or "\x00" in item for item in argv):
            raise TerminalRefused("TERMINAL_ARGV_INVALID")
        return {"method": "workbench.terminalOperation",
                "payload": {"action": "open", "argv": list(argv)}}
    if action == "send":
        if type(content) is not str or not content:
            raise TerminalRefused("TERMINAL_INPUT_INVALID")
        return {"method": "workbench.terminalOperation",
                "payload": {"action": "send", "content": content}}
    if action == "follow":
        if type(cursor) is not int or cursor < 0:
            raise TerminalRefused("TERMINAL_CURSOR_INVALID")
        # The Host wire cap for a follow page is 1000 (`contracts.py`); refusing here means a
        # mistaken page size fails before the wire, never at the Host validator.
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise TerminalRefused("FINITE_TERMINAL_OUTPUT_PAGE")
        return {"method": "workbench.terminalOperation",
                "payload": {"action": "follow", "cursor": cursor, "limit": limit}}
    return {"method": "workbench.terminalOperation", "payload": {"action": "interrupt"}}


def terminal_io_descriptor(*, enabled: bool = False) -> ToolDescriptor:
    """The catalogued declaration, default HIDDEN and unconfigured.

    Declared rather than omitted, following `tool_catalog.py`'s own rule: an unavailable
    capability must stay distinguishable from a forgotten one. It is HIDDEN by default because
    terminal input is a USER surface -- offering a model a handle that types into a user's
    process is the one thing G11.2 forbids. Enabling it is a Host decision, never a default.
    """
    return ToolDescriptor(
        tool_id=TERMINAL_TOOL_ID,
        schema_version=1,
        effect_class=ToolEffectClass.NON_IDEMPOTENT_COMMAND,
        arguments=(
            ArgumentSpec("operation", "string", True,
                         "one of: input, output, resize, close"),
            ArgumentSpec("terminal_id", "string", True, "the id returned by terminal open"),
            ArgumentSpec("content", "string", False, "input only: bounded bytes to send"),
            ArgumentSpec("cursor", "integer", False, "output only: byte cursor from a prior page"),
            ArgumentSpec("max_bytes", "integer", False, "output only: bounded page size"),
            ArgumentSpec("idempotency_key", "string", False,
                         "input/close: a repeated key returns the first receipt"),
        ),
        capabilities=("command", "jobs", "terminal"),
        timeout_s=30,
        max_output_bytes=8192,
        concurrent_safe=False,
        resources=("process:terminal",),
        visibility=Visibility.VISIBLE if enabled else Visibility.HIDDEN,
        source="runtime_native_terminal",
        configured=bool(enabled),
        unavailable_reason="" if enabled else
        "terminal input is a user surface; enabling it is a Host decision",
    )
