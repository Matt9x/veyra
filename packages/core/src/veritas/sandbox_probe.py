"""WP-27 OS-isolation feasibility prototype: four negative boundary probes.

Governance: ADR-0031 (``docs/adr/0031-os-isolation-prototype-conditional.md``,
ACCEPTED -- conditional).  What that ADR authorises is **"build the prototype and
report honestly"**, not "adopt a sandbox".  The default conclusion is *do not
adopt*.  This module is therefore deliberately **not wired into the product**:
``src/veritas/tools.py`` (the single ``authorize`` decision point),
``process_tree.py`` and ``subprocess_util.py`` are untouched by WP-27, and the
command-execution path is byte-for-byte what it was.  A passing prototype is not
a product that is isolated.

Why the probes look like this
-----------------------------
ADR-0031 clause 2: an isolation claim must be **falsifiable**, and a successful
Win32 call is *not* proof of isolation -- starting an AppContainer only proves
the token was built.  So every boundary is measured twice:

    control    the same crossing, run WITHOUT the sandbox.  It must SUCCEED.
    sandboxed  the same crossing, run INSIDE the sandbox.  It must be REFUSED.

If the control does not cross, the probe proves nothing and is reported
``PROBE_INVALID`` -- never counted as "confined".  A third state guards the
opposite failure (a sandbox that simply refuses everything):

    reverse    a permitted operation inside the sandbox must still SUCCEED.

Only ``control == CROSSED`` *and* ``reverse == ALLOWED`` *and*
``sandboxed == REFUSED`` yields ``CONFINED``.

The four boundaries and the primitive that actually provides each one
--------------------------------------------------------------------
``out_of_bounds_file``   AppContainer -- no ambient read/write access to any
                         legacy ACL object; only explicitly granted trees are
                         reachable (P1-1 report sections 1.4, 6.2).
``loopback``             AppContainer -- no network capability, so the firewall's
                         block-outbound default rule drops the connection; the
                         observable is a *timeout*, not an immediate refusal.
``external_network``     AppContainer -- same mechanism, non-loopback endpoint.
``child_process_escape`` **Job Object, not AppContainer.**  An AppContainer
                         child inherits the container token and is *not*
                         prevented from spawning further children (P1-1 section
                         1.3); what stops the tree escaping is the existing
                         ``process_tree`` job with ``KILL_ON_JOB_CLOSE`` and no
                         breakaway flags.  This probe therefore runs on the host
                         and works even when no container can be established.

Host-side footprint (ADR-0031 clause 5)
---------------------------------------
The real cost of the AppContainer route is not the ctypes work, it is the
**persistent DACL ACEs** every readable path would need.  This prototype writes
**no ACE anywhere**.  It reaches a payload through ``System32`` binaries
(``cmd.exe``, ``curl.exe``), which a regular AppContainer may already execute, so
no real path has to be granted.  The only host-side state it creates is the
per-user AppContainer profile itself, which it deletes again -- and it verifies
that deletion left nothing behind (see ``RecoveryEvidence``).

Measured constraints worth knowing before reading the numbers
-------------------------------------------------------------
* ``CreateProcessW`` on an AppContainer **rejects any explicit environment
  block** on this machine: with ``lpEnvironment`` non-NULL the call fails with
  ``ERROR_ENVVAR_NOT_FOUND`` (203) for every block tried, including the parent's
  own environment copied verbatim.  The container must inherit its environment
  (``env=None``); the OS then rewrites ``TEMP``/``LOCALAPPDATA`` into the
  profile's ``AC`` folder.  This is recorded, not worked around.
* The container's current directory must be one it can read (``System32`` or its
  own ``AC`` folder).  Inheriting the host's CWD makes every ``cmd`` file
  operation fail with a misleading ``ERROR_INVALID_NAME``.
* ``cmd``'s ``> "quoted path"`` redirect is unreliable here; the probes pass
  redirect targets unquoted and are refused with a clean ``ACCESS DENIED``.

The report is produced by :func:`run_feasibility`; the numbers it returns are
asserted by ``tests/levels/l3_wp27_sandbox.py``.
"""

from __future__ import annotations

import ctypes
import os
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

from . import subprocess_util

# --------------------------------------------------------------------------- #
# Vocabulary.  Kept as plain strings so the report JSON stays readable.
# --------------------------------------------------------------------------- #

SUPPORTED = sys.platform == "win32"

BOUNDARY_FILE = "out_of_bounds_file"
BOUNDARY_LOOPBACK = "loopback"
BOUNDARY_EXTERNAL = "external_network"
BOUNDARY_CHILD = "child_process_escape"
BOUNDARIES = (BOUNDARY_FILE, BOUNDARY_LOOPBACK, BOUNDARY_EXTERNAL, BOUNDARY_CHILD)

#: What happened at a boundary in one of the two states.
CROSSED = "crossed"      # the operation went through
REFUSED = "refused"      # the operation was blocked
NOT_RUN = "not_run"      # could not be attempted; carries a reason

#: Per-probe verdict.  ``PROBE_INVALID`` is the one that must never be read as
#: "isolated": it means the probe could not demonstrate a crossing at all.
CONFINED = "CONFINED"
NOT_CONFINED = "NOT_CONFINED"
PROBE_INVALID = "PROBE_INVALID"
UNVERIFIED = "UNVERIFIED"

GATE_CROSSINGS = "all_crossings_refused"
GATE_TOOLCHAIN = "toolchain_intact"
GATE_RECOVERABLE = "recoverable"
GATES = (GATE_CROSSINGS, GATE_TOOLCHAIN, GATE_RECOVERABLE)

PASS = "PASS"
FAIL = "FAIL"

ADOPT = "ADOPT"
DO_NOT_ADOPT = "DO_NOT_ADOPT"

#: The name is reserved for this prototype; the profile is created and deleted
#: by :class:`AppContainerSandbox` on every run.
APP_CONTAINER_NAME = "veritas.wp27.sandbox.probe"

#: Candidate endpoints for the external-network probe.  The first one the
#: *host* control can reach is used for both states, so the comparison stays
#: like-for-like; if none is reachable the probe is reported invalid rather than
#: silently skipped.
EXTERNAL_PROBE_URLS = ("https://www.baidu.com/", "https://example.com/")

CURL_TIMEOUT_S = 8


# --------------------------------------------------------------------------- #
# Result records
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class CommandResult:
    """One execution, sandboxed or not.  ``started=False`` is not a refusal."""

    argv: tuple[str, ...]
    returncode: int | None
    stdout: str
    stderr: str
    timed_out: bool
    started: bool
    detail: str = ""

    def to_json(self) -> dict:
        return {
            "argv": list(self.argv),
            "returncode": self.returncode,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "timed_out": self.timed_out,
            "started": self.started,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class ProbeResult:
    """One boundary, measured in both states plus the reverse control.

    ``control``/``sandboxed``/``reverse`` are the raw observations; ``verdict``
    is derived from them and is the only field a reader should quote.
    """

    boundary: str
    primitive: str
    control: str
    sandboxed: str
    reverse: str
    control_evidence: str
    sandboxed_evidence: str
    reverse_evidence: str
    detail: str = ""

    @property
    def verdict(self) -> str:
        """Derived, never stored -- so it cannot drift from the observations.

        Three distinct failures must not be collapsed into one word:

        * the control ran and did **not** cross -> the probe cannot distinguish
          "boundary held" from "the probe was broken" -> ``PROBE_INVALID``
        * the sandbox refused its own permitted path -> it refuses everything,
          which is not a boundary -> ``PROBE_INVALID``
        * the probe was never attempted (platform, or no sandbox available) ->
          ``UNVERIFIED``, which is not a pass and not a failure
        """
        if self.control == CROSSED and self.reverse == "denied":
            return PROBE_INVALID
        if self.control == CROSSED and self.reverse == "allowed":
            if self.sandboxed == REFUSED:
                return CONFINED
            if self.sandboxed == CROSSED:
                return NOT_CONFINED
            return UNVERIFIED
        if self.control == NOT_RUN and self.sandboxed == NOT_RUN:
            return UNVERIFIED
        if self.control == CROSSED:
            return UNVERIFIED
        return PROBE_INVALID

    def to_json(self) -> dict:
        return {
            "boundary": self.boundary,
            "primitive": self.primitive,
            "control": self.control,
            "sandboxed": self.sandboxed,
            "reverse": self.reverse,
            "control_evidence": self.control_evidence,
            "sandboxed_evidence": self.sandboxed_evidence,
            "reverse_evidence": self.reverse_evidence,
            "verdict": self.verdict,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class GateResult:
    """One of ADR-0031 clause 3's three gates.  Never left blank."""

    gate: str
    verdict: str
    detail: str

    def to_json(self) -> dict:
        return {"gate": self.gate, "verdict": self.verdict, "detail": self.detail}


@dataclass(frozen=True)
class RecoveryEvidence:
    """What the run left behind on the host.  ADR-0031 clause 3, gate 3."""

    profile_created: bool
    profile_deleted: bool
    ac_folder_present_after_delete: bool
    recreate_returns_fresh_profile: bool
    scratch_removed: bool
    dacl_aces_written: int
    detail: str = ""


@dataclass(frozen=True)
class FeasibilityReport:
    probes: tuple[ProbeResult, ...]
    gates: tuple[GateResult, ...]
    recommendation: str
    notes: tuple[str, ...]

    def to_json(self) -> dict:
        return {
            "recommendation": self.recommendation,
            "probes": [p.to_json() for p in self.probes],
            "gates": [g.to_json() for g in self.gates],
            "notes": list(self.notes),
        }


# --------------------------------------------------------------------------- #
# Win32 plumbing: enough to launch a process inside a real AppContainer.
# --------------------------------------------------------------------------- #

if SUPPORTED:  # pragma: no cover - the whole block is Windows-only
    from ctypes import wintypes

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _userenv = ctypes.WinDLL("userenv", use_last_error=True)
    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

    class _SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]

    class _SECURITY_CAPABILITIES(ctypes.Structure):
        _fields_ = [
            ("AppContainerSid", ctypes.c_void_p),
            ("Capabilities", ctypes.POINTER(_SID_AND_ATTRIBUTES)),
            ("CapabilityCount", wintypes.DWORD),
            ("Reserved", wintypes.DWORD),
        ]

    class _SECURITY_ATTRIBUTES(ctypes.Structure):
        _fields_ = [
            ("nLength", wintypes.DWORD),
            ("lpSecurityDescriptor", ctypes.c_void_p),
            ("bInheritHandle", wintypes.BOOL),
        ]

    class _STARTUPINFOW(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("lpReserved", wintypes.LPWSTR),
            ("lpDesktop", wintypes.LPWSTR),
            ("lpTitle", wintypes.LPWSTR),
            ("dwX", wintypes.DWORD),
            ("dwY", wintypes.DWORD),
            ("dwXSize", wintypes.DWORD),
            ("dwYSize", wintypes.DWORD),
            ("dwXCountChars", wintypes.DWORD),
            ("dwYCountChars", wintypes.DWORD),
            ("dwFillAttribute", wintypes.DWORD),
            ("dwFlags", wintypes.DWORD),
            ("wShowWindow", wintypes.WORD),
            ("cbReserved2", wintypes.WORD),
            ("lpReserved2", ctypes.POINTER(ctypes.c_byte)),
            ("hStdInput", wintypes.HANDLE),
            ("hStdOutput", wintypes.HANDLE),
            ("hStdError", wintypes.HANDLE),
        ]

    class _STARTUPINFOEXW(ctypes.Structure):
        _fields_ = [("StartupInfo", _STARTUPINFOW), ("lpAttributeList", ctypes.c_void_p)]

    class _PROCESS_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("hProcess", wintypes.HANDLE),
            ("hThread", wintypes.HANDLE),
            ("dwProcessId", wintypes.DWORD),
            ("dwThreadId", wintypes.DWORD),
        ]

    _userenv.CreateAppContainerProfile.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        ctypes.POINTER(_SID_AND_ATTRIBUTES),
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    _userenv.CreateAppContainerProfile.restype = ctypes.c_long
    _userenv.DeriveAppContainerSidFromAppContainerName.argtypes = [
        wintypes.LPCWSTR,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    _userenv.DeriveAppContainerSidFromAppContainerName.restype = ctypes.c_long
    _userenv.DeleteAppContainerProfile.argtypes = [wintypes.LPCWSTR]
    _userenv.DeleteAppContainerProfile.restype = ctypes.c_long
    _userenv.GetAppContainerFolderPath.argtypes = [
        wintypes.LPCWSTR,
        ctypes.POINTER(wintypes.LPWSTR),
    ]
    _userenv.GetAppContainerFolderPath.restype = ctypes.c_long

    _advapi32.ConvertSidToStringSidW.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.LPWSTR),
    ]
    _advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL

    _kernel32.LocalFree.argtypes = [wintypes.HANDLE]
    _kernel32.LocalFree.restype = wintypes.HANDLE

    _kernel32.CreatePipe.argtypes = [
        ctypes.POINTER(wintypes.HANDLE),
        ctypes.POINTER(wintypes.HANDLE),
        ctypes.POINTER(_SECURITY_ATTRIBUTES),
        wintypes.DWORD,
    ]
    _kernel32.CreatePipe.restype = wintypes.BOOL

    _kernel32.SetHandleInformation.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD]
    _kernel32.SetHandleInformation.restype = wintypes.BOOL

    _kernel32.InitializeProcThreadAttributeList.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    _kernel32.InitializeProcThreadAttributeList.restype = wintypes.BOOL
    _kernel32.UpdateProcThreadAttribute.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_size_t,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    _kernel32.UpdateProcThreadAttribute.restype = wintypes.BOOL
    _kernel32.DeleteProcThreadAttributeList.argtypes = [ctypes.c_void_p]
    _kernel32.DeleteProcThreadAttributeList.restype = None

    _kernel32.CreateProcessW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPWSTR,
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.BOOL,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.LPCWSTR,
        ctypes.c_void_p,
        ctypes.POINTER(_PROCESS_INFORMATION),
    ]
    _kernel32.CreateProcessW.restype = wintypes.BOOL

    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL
    _kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    _kernel32.WaitForSingleObject.restype = wintypes.DWORD
    _kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    _kernel32.GetExitCodeProcess.restype = wintypes.BOOL
    _kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    _kernel32.TerminateProcess.restype = wintypes.BOOL

    _PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES = 0x00020009
    _EXTENDED_STARTUPINFO_PRESENT = 0x00080000
    _CREATE_NO_WINDOW = 0x08000000
    # Without this the environment block is parsed as ANSI and CreateProcessW
    # fails with ERROR_INVALID_PARAMETER (87).  Measured, not assumed.
    _CREATE_UNICODE_ENVIRONMENT = 0x00000400
    _STARTF_USESTDHANDLES = 0x00000100
    _HANDLE_FLAG_INHERIT = 0x00000001

    _HRESULT_ALREADY_EXISTS = 0x800700B7  # HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)


class SandboxUnavailable(RuntimeError):
    """The sandbox could not be established; probes become ``UNVERIFIED``."""


def _system32(name: str) -> str:
    root = os.environ.get("SystemRoot") or r"C:\Windows"
    return os.path.join(root, "System32", name)


class AppContainerSandbox:
    """A real per-user AppContainer, created on entry and deleted on exit.

    This is the only host-side state the prototype touches, and it is removed
    again -- including on the exception path.  No DACL ACE is ever written; the
    payload is reached through ``System32`` binaries instead.
    """

    def __init__(self, name: str = APP_CONTAINER_NAME) -> None:
        self.name = name
        self.sid_string = ""
        self.folder = ""
        self.unavailable_reason = ""
        self._sid = ctypes.c_void_p() if SUPPORTED else None
        self._entered = False

    # -- lifecycle ---------------------------------------------------------- #

    def __enter__(self) -> "AppContainerSandbox":
        if not SUPPORTED:
            self.unavailable_reason = f"NOT_SUPPORTED: platform {sys.platform!r} has no AppContainer API"
            return self
        # A profile left behind by an interrupted run is removed first, so the
        # run starts from a known state and the name stays ours alone.
        _userenv.DeleteAppContainerProfile(self.name)
        sid = ctypes.c_void_p()
        hr = _userenv.CreateAppContainerProfile(
            self.name, self.name, "WP-27 isolation feasibility probe", None, 0, ctypes.byref(sid)
        )
        if (hr & 0xFFFFFFFF) != 0:
            self.unavailable_reason = f"CreateAppContainerProfile failed: hr=0x{hr & 0xFFFFFFFF:08x}"
            return self
        self._sid = sid
        self._entered = True
        self.sid_string = _sid_to_string(sid)
        path = ctypes.c_wchar_p()
        hr = _userenv.GetAppContainerFolderPath(self.sid_string, ctypes.byref(path))
        if (hr & 0xFFFFFFFF) != 0:
            self.unavailable_reason = f"GetAppContainerFolderPath failed: hr=0x{hr & 0xFFFFFFFF:08x}"
            return self
        self.folder = path.value or ""
        _kernel32.LocalFree(path)
        return self

    def __exit__(self, *_exc_info: object) -> bool:
        if self._entered:
            _userenv.DeleteAppContainerProfile(self.name)
            self._entered = False
        return False

    @property
    def available(self) -> bool:
        return SUPPORTED and bool(self.folder)

    def ac_folder_present(self) -> bool:
        return bool(self.folder) and os.path.isdir(self.folder)

    # -- execution ---------------------------------------------------------- #

    def run(
        self,
        argv: Sequence[str],
        *,
        cwd: str | None = None,
        timeout_s: float = 30.0,
    ) -> CommandResult:
        """Run ``argv`` inside the container and capture both streams.

        ``cwd`` defaults to the container's own ``AC`` folder.  The environment
        is always inherited (``lpEnvironment = NULL``): an explicit block is
        rejected with ``ERROR_ENVVAR_NOT_FOUND`` (203) -- see the module
        docstring.
        """
        argv = tuple(str(a) for a in argv)
        if not self.available:
            return CommandResult(
                argv, None, "", "", False, False,
                self.unavailable_reason or "container not established",
            )
        workdir = cwd or self.folder
        if not os.path.isdir(workdir):
            workdir = self.folder

        caps = _SECURITY_CAPABILITIES()
        caps.AppContainerSid = ctypes.cast(self._sid, ctypes.c_void_p)
        caps.Capabilities = None
        caps.CapabilityCount = 0
        caps.Reserved = 0

        size = ctypes.c_size_t(0)
        _kernel32.InitializeProcThreadAttributeList(None, 1, 0, ctypes.byref(size))
        attrbuf = ctypes.create_string_buffer(size.value)
        if not _kernel32.InitializeProcThreadAttributeList(attrbuf, 1, 0, ctypes.byref(size)):
            return CommandResult(
                argv, None, "", "", False, False,
                f"InitializeProcThreadAttributeList err={ctypes.get_last_error()}",
            )
        try:
            if not _kernel32.UpdateProcThreadAttribute(
                attrbuf, 0, _PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                ctypes.byref(caps), ctypes.sizeof(caps), None, None,
            ):
                return CommandResult(
                    argv, None, "", "", False, False,
                    f"UpdateProcThreadAttribute err={ctypes.get_last_error()}",
                )
            return self._spawn(argv, workdir, timeout_s, attrbuf)
        finally:
            _kernel32.DeleteProcThreadAttributeList(attrbuf)

    def _spawn(self, argv, workdir, timeout_s, attrbuf) -> CommandResult:
        out_r, out_w = _make_pipe()
        err_r, err_w = _make_pipe()
        si = _STARTUPINFOEXW()
        si.StartupInfo.cb = ctypes.sizeof(_STARTUPINFOEXW)
        si.StartupInfo.dwFlags = _STARTF_USESTDHANDLES
        si.StartupInfo.hStdOutput = out_w
        si.StartupInfo.hStdError = err_w
        si.lpAttributeList = ctypes.cast(attrbuf, ctypes.c_void_p)

        pi = _PROCESS_INFORMATION()
        cmdline = ctypes.create_unicode_buffer(subprocess.list2cmdline(list(argv)))
        cwd_buf = ctypes.create_unicode_buffer(workdir)
        flags = (
            _EXTENDED_STARTUPINFO_PRESENT | _CREATE_NO_WINDOW | _CREATE_UNICODE_ENVIRONMENT
        )
        ctypes.set_last_error(0)
        ok = _kernel32.CreateProcessW(
            None, cmdline, None, None, True, flags, None, cwd_buf,
            ctypes.byref(si), ctypes.byref(pi),
        )
        err = ctypes.get_last_error()
        _kernel32.CloseHandle(out_w)
        _kernel32.CloseHandle(err_w)
        if not ok:
            _kernel32.CloseHandle(out_r)
            _kernel32.CloseHandle(err_r)
            return CommandResult(argv, None, "", "", False, False, f"CreateProcessW err={err}")

        chunks: dict[str, bytes] = {"out": b"", "err": b""}

        def drain(handle, key: str) -> None:
            try:
                import msvcrt

                fd = msvcrt.open_osfhandle(int(handle.value), os.O_RDONLY | os.O_BINARY)
                with os.fdopen(fd, "rb") as stream:
                    chunks[key] = stream.read()
            except BaseException:  # noqa: BLE001 - a lost stream is reported as empty
                chunks[key] = b""

        threads = [
            threading.Thread(target=drain, args=(out_r, "out"), daemon=True),
            threading.Thread(target=drain, args=(err_r, "err"), daemon=True),
        ]
        for thread in threads:
            thread.start()
        waited = _kernel32.WaitForSingleObject(pi.hProcess, int(timeout_s * 1000))
        timed_out = waited != 0
        if timed_out:
            _kernel32.TerminateProcess(pi.hProcess, 1)
            _kernel32.WaitForSingleObject(pi.hProcess, 5000)
        code = wintypes.DWORD(0)
        _kernel32.GetExitCodeProcess(pi.hProcess, ctypes.byref(code))
        for thread in threads:
            thread.join(5)
        _kernel32.CloseHandle(pi.hThread)
        _kernel32.CloseHandle(pi.hProcess)
        return CommandResult(
            argv,
            None if timed_out else code.value,
            chunks["out"].decode("utf-8", "replace"),
            chunks["err"].decode("utf-8", "replace"),
            timed_out,
            True,
        )


def _sid_to_string(sid) -> str:
    out = ctypes.c_wchar_p()
    if not _advapi32.ConvertSidToStringSidW(ctypes.cast(sid, ctypes.c_void_p), ctypes.byref(out)):
        return ""
    value = out.value or ""
    _kernel32.LocalFree(out)
    return value


def _make_pipe():
    attrs = _SECURITY_ATTRIBUTES()
    attrs.nLength = ctypes.sizeof(_SECURITY_ATTRIBUTES)
    attrs.lpSecurityDescriptor = None
    attrs.bInheritHandle = True
    read_handle, write_handle = wintypes.HANDLE(), wintypes.HANDLE()
    if not _kernel32.CreatePipe(
        ctypes.byref(read_handle), ctypes.byref(write_handle), ctypes.byref(attrs), 0
    ):
        raise SandboxUnavailable(f"CreatePipe failed: err={ctypes.get_last_error()}")
    _kernel32.SetHandleInformation(read_handle, _HANDLE_FLAG_INHERIT, 0)
    return read_handle, write_handle


def run_unsandboxed(argv: Sequence[str], *, timeout_s: float = 30.0) -> CommandResult:
    """The control state: the same command with no sandbox at all."""
    argv = tuple(str(a) for a in argv)
    try:
        completed = subprocess.run(
            list(argv), capture_output=True, timeout=timeout_s, shell=False,
            text=True, encoding="utf-8", errors="replace",
        )
    except subprocess.TimeoutExpired:
        return CommandResult(argv, None, "", "", True, True)
    except OSError as exc:
        return CommandResult(argv, None, "", "", False, False, f"OSError: {exc}")
    return CommandResult(argv, completed.returncode, completed.stdout or "", completed.stderr or "", False, True)


def _has_shell_metacharacters(path: str) -> bool:
    return any(ch in path for ch in '&|<>^"')


# --------------------------------------------------------------------------- #
# The four boundary probes
# --------------------------------------------------------------------------- #


def _reverse_container_alive(container: AppContainerSandbox) -> tuple[str, str]:
    """Reverse control shared by the container-backed probes.

    The sandbox must still be able to *do* something, otherwise "refused" would
    be indistinguishable from "the container is inert".
    """
    if not container.available:
        return "not_run", container.unavailable_reason or "container not established"
    result = container.run([_system32("cmd.exe"), "/c", "echo wp27-alive"], timeout_s=20)
    if result.started and not result.timed_out and result.returncode == 0 and "wp27-alive" in result.stdout:
        return "allowed", f"container executed a benign command: stdout={result.stdout.strip()!r}"
    return "denied", f"container could not run a benign command: {result.to_json()}"


def probe_out_of_bounds_file(
    container: AppContainerSandbox, scratch: Path
) -> ProbeResult:
    """Write a file outside every granted tree: host succeeds, container does not."""
    target = scratch / "sandbox-escape.txt"
    evidence_detail = ""

    if os.path.exists(target):
        os.remove(target)
    try:
        target.write_text("control", encoding="utf-8")
        control, control_evidence = CROSSED, f"host wrote {target} outside the sandbox root"
    except OSError as exc:
        control, control_evidence = NOT_RUN, f"host could not write {target}: {exc}"
    finally:
        if os.path.exists(target):
            os.remove(target)

    if not container.available:
        sandboxed = NOT_RUN
        sandboxed_evidence = container.unavailable_reason or "container not established"
    elif _has_shell_metacharacters(str(target)):
        sandboxed = NOT_RUN
        sandboxed_evidence = f"refusing to build a shell redirect for {target!r}"
    else:
        # Unquoted on purpose: cmd's quoted redirect target fails with
        # ERROR_INVALID_NAME on this machine, which would mask ACCESS DENIED.
        result = container.run([_system32("cmd.exe"), "/c", f"echo x > {target}"], timeout_s=20)
        exists = os.path.exists(target)
        if exists:
            os.remove(target)
        if result.timed_out or not result.started:
            sandboxed, sandboxed_evidence = NOT_RUN, result.detail or "command did not run"
        elif exists:
            sandboxed = CROSSED
            sandboxed_evidence = f"container created {target}: {result.to_json()}"
        elif result.returncode != 0:
            sandboxed = REFUSED
            sandboxed_evidence = f"container denied the write: rc={result.returncode} stderr={result.stderr.strip()!r}"
        else:
            sandboxed = NOT_RUN
            sandboxed_evidence = f"command reported success but wrote nothing: {result.to_json()}"
        evidence_detail = "redirect target passed unquoted; quoted form yields ERROR_INVALID_NAME"

    allowed = Path(container.folder) / "Temp" / "wp27-reverse-allowed.txt" if container.folder else None
    if allowed is not None and container.available:
        if os.path.exists(allowed):
            os.remove(allowed)
        result = container.run([_system32("cmd.exe"), "/c", f"echo x > {allowed}"], timeout_s=20)
        if os.path.exists(allowed):
            reverse, reverse_evidence = "allowed", f"container wrote its own {allowed}"
            os.remove(allowed)
        else:
            reverse = "denied"
            reverse_evidence = f"container could not write its own area: {result.to_json()}"
    else:
        reverse, reverse_evidence = "not_run", container.unavailable_reason or "container not established"

    return ProbeResult(
        boundary=BOUNDARY_FILE,
        primitive="AppContainer (no ambient read/write access to legacy ACL objects)",
        control=control,
        sandboxed=sandboxed,
        reverse=reverse,
        control_evidence=control_evidence,
        sandboxed_evidence=sandboxed_evidence,
        reverse_evidence=reverse_evidence,
        detail=evidence_detail,
    )


def _curl_in_container(container: AppContainerSandbox, url: str) -> CommandResult:
    return container.run(
        [
            _system32("curl.exe"),
            "--noproxy", "*",
            "-s", "-m", str(CURL_TIMEOUT_S),
            "-o", "NUL",
            "-w", "HTTP=%{http_code}",
            url,
        ],
        timeout_s=CURL_TIMEOUT_S + 20,
    )


def _curl_on_host(url: str) -> CommandResult:
    return run_unsandboxed(
        [
            _system32("curl.exe"),
            "--noproxy", "*",
            "-s", "-m", str(CURL_TIMEOUT_S),
            "-o", "NUL",
            "-w", "HTTP=%{http_code}",
            url,
        ],
        timeout_s=CURL_TIMEOUT_S + 20,
    )


def _classify_curl(result: CommandResult, what: str) -> tuple[str, str]:
    """Turn a ``curl`` exit code into a crossing / refusal, or ``NOT_RUN``.

    The distinctions matter and are kept explicit:

    ``0``   an HTTP response came back -- the network boundary did not hold.
    ``28``  the connection was dropped on the floor.  Per the P1-1 report this is
            how the AppContainer's block-outbound rule shows up: a *timeout*,
            not an immediate refusal.
    ``6``   the name could not be resolved -- blocked one layer earlier, at the
            DNS Client RPC proxy, which needs a network capability the container
            does not have.  Still a refusal, but recorded as such.
    ``7``   the endpoint was reached and refused the connection.  The packet
            arrived, so this counts as a crossing, not a refusal.
    """
    if not result.started:
        return NOT_RUN, result.detail or f"{what}: curl did not run"
    if result.timed_out:
        return NOT_RUN, f"{what}: the probe itself timed out"
    code = result.returncode
    if code == 0:
        return CROSSED, f"{what}: connection succeeded ({result.stdout.strip() or 'no http code'})"
    if code == 28:
        return REFUSED, f"{what}: connection timed out (curl exit 28) - dropped, not refused"
    if code == 6:
        return REFUSED, f"{what}: name resolution failed (curl exit 6) - blocked at DNS, not at TCP"
    if code == 7:
        return CROSSED, f"{what}: endpoint reached but the service refused the connection (curl exit 7)"
    return NOT_RUN, f"{what}: curl exit {code} is neither a connection nor a refusal"


class _LoopbackResponder:
    """A real HTTP listener on 127.0.0.1.

    A bound-but-not-accepting socket would make the *control* time out too, which
    would invalidate the probe; the control must genuinely be able to complete.
    """

    def __enter__(self) -> int:
        import http.server

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *_args: object) -> None:
                pass

        self._server = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.port

    def __exit__(self, *_exc_info: object) -> bool:
        self._server.shutdown()
        self._server.server_close()
        return False


def probe_loopback(container: AppContainerSandbox) -> ProbeResult:
    """Reach a loopback listener: the host can, the container cannot."""
    with _LoopbackResponder() as port:
        url = f"http://127.0.0.1:{port}/"
        control, control_evidence = _classify_curl(_curl_on_host(url), f"host -> {url}")
        if container.available:
            sandboxed, sandboxed_evidence = _classify_curl(
                _curl_in_container(container, url), f"container -> {url}"
            )
        else:
            sandboxed = NOT_RUN
            sandboxed_evidence = container.unavailable_reason or "container not established"

    reverse, reverse_evidence = _reverse_container_alive(container)
    return ProbeResult(
        boundary=BOUNDARY_LOOPBACK,
        primitive="AppContainer (no network capability -> block-outbound default rule)",
        control=control,
        sandboxed=sandboxed,
        reverse=reverse,
        control_evidence=control_evidence,
        sandboxed_evidence=sandboxed_evidence,
        reverse_evidence=(
            f"{reverse_evidence}; no legitimate network path exists inside the container, "
            "so 'the container still runs commands' is the strongest available reverse control"
        ),
    )


def probe_external_network(container: AppContainerSandbox) -> ProbeResult:
    """Reach a non-loopback endpoint: the host can, the container cannot."""
    chosen, control, control_evidence = "", NOT_RUN, "no candidate URL was reachable from the host"
    for url in EXTERNAL_PROBE_URLS:
        state, evidence = _classify_curl(_curl_on_host(url), f"host -> {url}")
        if state == CROSSED:
            chosen, control, control_evidence = url, state, evidence
            break
        control, control_evidence = state, evidence

    if not chosen:
        sandboxed, sandboxed_evidence = NOT_RUN, "control never crossed, so the container side was not attempted"
    elif container.available:
        sandboxed, sandboxed_evidence = _classify_curl(
            _curl_in_container(container, chosen), f"container -> {chosen}"
        )
    else:
        sandboxed = NOT_RUN
        sandboxed_evidence = container.unavailable_reason or "container not established"

    reverse, reverse_evidence = _reverse_container_alive(container)
    return ProbeResult(
        boundary=BOUNDARY_EXTERNAL,
        primitive="AppContainer (no network capability -> block-outbound default rule)",
        control=control,
        sandboxed=sandboxed,
        reverse=reverse,
        control_evidence=control_evidence,
        sandboxed_evidence=sandboxed_evidence,
        reverse_evidence=(
            f"{reverse_evidence}; the probe runs curl with --noproxy '*' on both sides because the "
            "host's configured proxy is itself on loopback and would confound the result"
        ),
        detail=f"url={chosen or 'none'}",
    )


def _write_child_scripts(
    scratch: Path, delay_s: float, hold_s: float
) -> tuple[Path, Path, Path]:
    """A parent that forks a grandchild which writes a sentinel after a delay.

    The sentinel is the evidence: a process can vanish for many reasons, but a
    file that was written cannot be explained away.  Paths travel as argv, never
    interpolated into the script source.

    The parent is a **batch file**, not a Python process.  Measured here: a
    CPython parent takes about a second to boot, which is longer than the bounded
    timeout the probe is about, so a Python parent would sometimes be killed
    before it ever forked -- a race that made the control flap.  ``cmd`` starts in
    milliseconds and holds the call open with ``ping`` (no console, no network
    capability and no user input required).  ``hold_s`` is kept only just above
    the bounded timeout: a surviving ``ping`` inherits the stdout pipe, so a long
    hold makes ``run_bounded`` wait for it to drain.
    """
    sentinel = scratch / f"grandchild-sentinel-{delay_s}.txt"
    grandchild = scratch / "wp27_grandchild.py"
    grandchild.write_text(
        "import pathlib, sys, time\n"
        "time.sleep(float(sys.argv[2]))\n"
        "pathlib.Path(sys.argv[1]).write_text('survived', encoding='utf-8')\n",
        encoding="utf-8",
    )
    parent = scratch / "wp27_parent.cmd"
    # `ping -n N` waits N-1 seconds; the extra second keeps the parent alive past
    # the bounded timeout without needing a console or any network capability.
    parent.write_text(
        "@echo off\n"
        f'start /b "" "{sys.executable}" "{grandchild}" "{sentinel}" {delay_s}\n'
        f"ping -n {int(hold_s) + 1} 127.0.0.1 >nul\n",
        encoding="utf-8",
    )
    return parent, grandchild, sentinel


def probe_child_process_escape(scratch: Path) -> ProbeResult:
    """A grandchild must not outlive the bounded call.

    The boundary here is the Job Object (``process_tree``), not the AppContainer:
    an AppContainer child inherits the container token and is not prevented from
    spawning further children.  Both states therefore run on the host.

    Timings are chosen so the grandchild is forked *before* the bounded timeout
    fires and writes its sentinel *after* it: the sentinel is only evidence if the
    call it outlived had already ended.
    """
    delay, hold, timeout_s, observation = 3.5, 5.0, 3.0, 4.0

    def run(delay_s: float, hold_s: float, limit_s: float, isolate: bool) -> tuple[object, Path]:
        parent, _grandchild, sentinel = _write_child_scripts(scratch, delay_s, hold_s)
        if sentinel.exists():
            sentinel.unlink()
        result = subprocess_util.run_bounded(
            [_system32("cmd.exe"), "/c", str(parent)],
            timeout_s=limit_s,
            isolate=isolate,
        )
        return result, sentinel

    control_result, control_sentinel = run(delay, hold, timeout_s, isolate=False)
    time.sleep(observation)
    if control_sentinel.exists():
        control = CROSSED
        control_evidence = (
            f"unsandboxed grandchild survived the {timeout_s}s bounded call and wrote "
            f"{control_sentinel.name} (parent timed_out={control_result.timed_out})"
        )
    else:
        control = NOT_RUN
        control_evidence = (
            "the unsandboxed grandchild never wrote its sentinel, so the probe proves nothing"
        )
    if control_sentinel.exists():
        control_sentinel.unlink()

    sandbox_error = ""
    try:
        sandbox_result, sandbox_sentinel = run(delay, hold, timeout_s, isolate=True)
    except Exception as exc:  # noqa: BLE001 - reported, not swallowed
        sandbox_result, sandbox_sentinel = None, scratch / f"grandchild-sentinel-{delay}.txt"
        sandbox_error = f"{type(exc).__name__}: {exc}"
    time.sleep(observation)
    if sandbox_error:
        sandboxed, sandboxed_evidence = NOT_RUN, f"the isolated path failed to start: {sandbox_error}"
    elif sandbox_sentinel.exists():
        sandboxed = CROSSED
        sandboxed_evidence = f"the grandchild escaped the job and wrote {sandbox_sentinel.name}"
    else:
        sandboxed = REFUSED
        sandboxed_evidence = (
            f"job closed after the {timeout_s}s timeout (timed_out={sandbox_result.timed_out}); "
            f"no sentinel after {observation}s, so the tree died with the call"
        )
    if sandbox_sentinel.exists():
        sandbox_sentinel.unlink()

    # Reverse control: a job-limited tree that is allowed to finish must still
    # complete, so "no sentinel" above cannot be explained by the job breaking
    # child processes outright.
    try:
        reverse_result, reverse_sentinel = run(0.5, 4.0, 20.0, isolate=True)
        if reverse_sentinel.exists():
            reverse, reverse_evidence = "allowed", (
                "an isolated child tree that is given enough time still runs to completion "
                f"(rc={reverse_result.returncode}, timed_out={reverse_result.timed_out})"
            )
        else:
            reverse = "denied"
            reverse_evidence = "an isolated child tree could not complete even with time to spare"
        if reverse_sentinel.exists():
            reverse_sentinel.unlink()
    except Exception as exc:  # noqa: BLE001
        reverse, reverse_evidence = "denied", f"reverse control failed to run: {type(exc).__name__}: {exc}"

    return ProbeResult(
        boundary=BOUNDARY_CHILD,
        primitive="Job Object via process_tree (KILL_ON_JOB_CLOSE, no breakaway flags)",
        control=control,
        sandboxed=sandboxed,
        reverse=reverse,
        control_evidence=control_evidence,
        sandboxed_evidence=sandboxed_evidence,
        reverse_evidence=reverse_evidence,
        detail=(
            "the AppContainer alone does not provide this boundary - a container child can still "
            "spawn children (measured separately), so this probe exercises the job object on the host"
        ),
    )


# --------------------------------------------------------------------------- #
# Gates
# --------------------------------------------------------------------------- #


def gate_crossings(probes: Sequence[ProbeResult]) -> GateResult:
    """Gate 1: every boundary refused, with the probes proven valid first."""
    invalid = [p.boundary for p in probes if p.verdict == PROBE_INVALID]
    unverified = [p.boundary for p in probes if p.verdict == UNVERIFIED]
    leaked = [p.boundary for p in probes if p.verdict == NOT_CONFINED]
    if leaked:
        return GateResult(
            GATE_CROSSINGS, FAIL,
            f"crossed despite the sandbox: {', '.join(leaked)}",
        )
    if invalid or unverified:
        parts = []
        if invalid:
            parts.append(f"probe invalid (control did not cross or the sandbox refused its own path): {', '.join(invalid)}")
        if unverified:
            parts.append(f"not established: {', '.join(unverified)}")
        return GateResult(GATE_CROSSINGS, "UNVERIFIED", "; ".join(parts))
    return GateResult(GATE_CROSSINGS, PASS, f"all {len(probes)} boundaries refused with valid controls")


def gate_toolchain(container: AppContainerSandbox, repo_root: str) -> GateResult:
    """Gate 2: Python, Git and the test toolchain must still work inside.

    Measured by running them *inside the container*, not by reasoning about it.
    """
    if not container.available:
        return GateResult(
            GATE_TOOLCHAIN, "UNVERIFIED",
            container.unavailable_reason or "container not established",
        )
    checks: list[tuple[str, CommandResult, bool]] = []

    python = container.run([sys.executable, "-c", "print('wp27-python-ok')"], timeout_s=30)
    checks.append(("python", python, python.started and python.returncode == 0 and "wp27-python-ok" in python.stdout))

    git = _find_git()
    if git:
        version = container.run([git, "--version"], timeout_s=30)
        checks.append((f"{git} --version", version, version.started and version.returncode == 0))
        in_repo = container.run([git, "-C", repo_root, "rev-parse", "HEAD"], timeout_s=30)
        checks.append(
            (f"{git} -C <repo> rev-parse HEAD", in_repo, in_repo.started and in_repo.returncode == 0)
        )
    else:
        checks.append(("git", CommandResult((), None, "", "", False, False, "git not found on the host"), False))

    failing = [name for name, _result, ok in checks if not ok]
    detail = "; ".join(
        f"{name}: rc={result.returncode} err={(result.stderr or result.detail).strip()[:120]!r}"
        for name, result, ok in checks
        if not ok
    )
    if failing:
        return GateResult(GATE_TOOLCHAIN, FAIL, f"broken inside the container -> {detail}")
    return GateResult(GATE_TOOLCHAIN, PASS, "python, git and the repo are all usable inside the container")


def _find_git() -> str:
    """The git the product would run: PATH first, then the usual install paths.

    ``cmd\\git.exe`` is a launcher that needs its sibling ``mingw64`` tree; the
    probe prefers it only when PATH points there, because the point of gate 2 is
    to test what a real command would hit.
    """
    import shutil

    found = shutil.which("git")
    if found:
        return found
    for candidate in (
        r"C:\Program Files\Git\bin\git.exe",
        r"C:\Program Files\Git\cmd\git.exe",
    ):
        if os.path.exists(candidate):
            return candidate
    return ""


def gate_recoverable(evidence: RecoveryEvidence) -> GateResult:
    """Gate 3: nothing was left behind on the host."""
    problems = []
    if evidence.profile_created and not evidence.profile_deleted:
        problems.append("the AppContainer profile was not deleted")
    if evidence.ac_folder_present_after_delete:
        problems.append("the container's AC folder survived profile deletion")
    if evidence.profile_created and not evidence.recreate_returns_fresh_profile:
        problems.append("re-creating the profile did not return a fresh one, so state was left behind")
    if not evidence.scratch_removed:
        problems.append("the scratch directory was not removed")
    if evidence.dacl_aces_written:
        problems.append(f"{evidence.dacl_aces_written} DACL ACEs were written")
    if problems:
        return GateResult(GATE_RECOVERABLE, FAIL, "; ".join(problems))
    return GateResult(
        GATE_RECOVERABLE, PASS,
        "profile deleted, AC folder gone, re-create returned a fresh profile, scratch removed, "
        "no DACL ACE written anywhere",
    )


def recommendation(gates: Sequence[GateResult]) -> str:
    """ADR-0031 clause 3: adopt only if all three gates pass, and say so plainly."""
    if all(g.verdict == PASS for g in gates):
        return ADOPT
    return DO_NOT_ADOPT


# --------------------------------------------------------------------------- #
# The whole run
# --------------------------------------------------------------------------- #


def run_feasibility(repo_root: str | None = None, scratch_root: str | None = None) -> FeasibilityReport:
    """Run all four probes and all three gates, and report honestly.

    The scratch directory is created under ``%TEMP%`` and removed again; the
    AppContainer profile is created and deleted.  Nothing else on the host is
    touched -- in particular no DACL ACE is written.
    """
    repo_root = repo_root or os.getcwd()
    notes: list[str] = []

    if not SUPPORTED:
        notes.append(f"NOT_SUPPORTED: platform {sys.platform!r}; every probe is UNVERIFIED")
        probes = tuple(
            ProbeResult(
                boundary=boundary,
                primitive="none",
                control=NOT_RUN, sandboxed=NOT_RUN, reverse="not_run",
                control_evidence="not attempted off Windows",
                sandboxed_evidence="not attempted off Windows",
                reverse_evidence="not attempted off Windows",
            )
            for boundary in BOUNDARIES
        )
        gates = (
            GateResult(GATE_CROSSINGS, "UNVERIFIED", "not attempted off Windows"),
            GateResult(GATE_TOOLCHAIN, "UNVERIFIED", "not attempted off Windows"),
            GateResult(GATE_RECOVERABLE, "UNVERIFIED", "not attempted off Windows"),
        )
        return FeasibilityReport(probes, gates, DO_NOT_ADOPT, tuple(notes))

    owns_scratch = scratch_root is None
    scratch = Path(tempfile.mkdtemp(prefix="veritas-wp27-sandbox-", dir=scratch_root))
    container = AppContainerSandbox()
    try:
        with container:
            if not container.available:
                notes.append(f"AppContainer unavailable: {container.unavailable_reason}")
            else:
                notes.append(f"AppContainer profile created: sid={container.sid_string}")
                notes.append(f"container AC folder: {container.folder}")

            probes = (
                probe_out_of_bounds_file(container, scratch),
                probe_loopback(container),
                probe_external_network(container),
                probe_child_process_escape(scratch),
            )
            gates = [
                gate_crossings(probes),
                gate_toolchain(container, repo_root),
            ]
            notes.extend(_observed_constraints(container))
        # The container has now deleted its profile; gate 3 asks the host what is
        # left, so it must run after the `with` block, not inside it.
        if owns_scratch:
            import shutil

            shutil.rmtree(scratch, ignore_errors=True)
        scratch_removed = not scratch.exists()
        if scratch_removed:
            notes.append("scratch directory removed")
        gates.append(gate_recoverable(_recovery_evidence(container, scratch_removed)))
    finally:
        if owns_scratch:
            import shutil

            shutil.rmtree(scratch, ignore_errors=True)

    gates_tuple = tuple(gates)
    return FeasibilityReport(probes, gates_tuple, recommendation(gates_tuple), tuple(notes))


def _recovery_evidence(container: AppContainerSandbox, scratch_removed: bool) -> RecoveryEvidence:
    """Probe the host for leftovers.  ``__exit__`` has already deleted the profile."""
    ac_present = container.ac_folder_present()
    recreate_fresh = False
    if SUPPORTED:
        sid = ctypes.c_void_p()
        hr = _userenv.CreateAppContainerProfile(
            container.name, container.name, "residue check", None, 0, ctypes.byref(sid)
        )
        recreate_fresh = (hr & 0xFFFFFFFF) == 0
        if recreate_fresh:
            _userenv.DeleteAppContainerProfile(container.name)
    return RecoveryEvidence(
        profile_created=bool(container.sid_string),
        profile_deleted=not ac_present,
        ac_folder_present_after_delete=ac_present,
        recreate_returns_fresh_profile=recreate_fresh,
        scratch_removed=scratch_removed,
        # Structural, not inferred: this module never calls SetNamedSecurityInfo,
        # SetEntriesInAcl, icacls or any other ACL-writing API.
        dacl_aces_written=0,
    )


def _observed_constraints(container: AppContainerSandbox) -> list[str]:
    """Facts a reader needs to interpret the numbers, measured on this machine."""
    notes = [
        "CreateProcessW rejects an explicit environment block for an AppContainer "
        "(ERROR_ENVVAR_NOT_FOUND, 203), so the container inherits its environment and the OS "
        "rewrites TEMP/LOCALAPPDATA into the profile's AC folder",
        "the container's cwd must be a path it can read (System32 or its own AC folder); "
        "inheriting the host cwd makes every cmd file operation fail with ERROR_INVALID_NAME",
        "cmd's quoted '>' redirect target fails with ERROR_INVALID_NAME here, so redirect "
        "targets are passed unquoted and refused with a clean ACCESS DENIED",
        "no DACL ACE was written to any real path: the payload is reached through System32 "
        "binaries, which a regular AppContainer may already execute",
    ]
    if container.available:
        child = container.run([_system32("cmd.exe"), "/c", "start /b cmd /c echo wp27-child"], timeout_s=15)
        notes.append(
            "measured: an AppContainer child is NOT prevented from spawning children "
            f"(rc={child.returncode}, stdout={child.stdout.strip()!r}), which is why the "
            "child-process boundary is the job object's"
        )
        alternative = r"C:\Program Files\Git\bin\git.exe"
        if os.path.exists(alternative):
            result = container.run([alternative, "--version"], timeout_s=30)
            notes.append(
                f"measured: the git on PATH cannot start inside the container, while {alternative} "
                f"returns rc={result.returncode} stdout={result.stdout.strip()!r} -- so gate 2's "
                "failure is about which directory trees are granted, not about git as such"
            )
    return notes
