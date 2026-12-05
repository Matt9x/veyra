"""Windows Job Object process-tree isolation, driven from plain CPython via ctypes.

Why this module exists
----------------------
`subprocess_util.run_bounded()` always *returns* after a timeout, but
`Popen.kill()` terminates only the direct child.  A grandchild that inherited
stdout/stderr survives the timeout, keeps the pipe write ends open, and keeps
running -- the bounded call reports success while an unaccounted process is
still alive.  P1-2 closes that hole.

The Windows primitive for "the whole tree dies" is an anonymous **Job Object**
created with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`: closing the last handle to
the job terminates every process associated with it.  Nested jobs exist since
Windows 8, so this also works when Veritas itself already runs inside a job --
which is the case on this machine (chain WorkBuddyAI -> sandbox-cli -> bash x3 ->
python).  That was measured, not assumed: see
`.workbuddy-ai/audit/2026-09-17-P1-1-appcontainer-feasibility.md` section 4.2,
which also established that every symbol used here resolves through stdlib
`ctypes` (no `pywin32`, no new dependency).

Two hard rules, both taken from that report (section 4.1):

* `JOB_OBJECT_LIMIT_BREAKAWAY_OK` and `JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK`
  are NEVER set.  `CREATE_BREAKAWAY_FROM_JOB` only detaches a child when the job
  allows breakaway, so not setting them is what makes escape impossible.
* `JOB_OBJECT_LIMIT_ACTIVE_PROCESS` is deliberately NOT set either.  It would
  make any legitimate multi-process command (`pytest -n`, `npm`, a test suite
  that forks) fail.  The guarantee we need is "cannot escape, dies with the
  call", not "cannot fork".

Every Win32 call declares `argtypes`/`restype`.  A `HANDLE` silently truncated
to 32 bits is the classic failure mode here; the feasibility probe hit exactly
that bug once (`GetCurrentProcess.restype` unset -> `IsProcessInJob` returned
`ERROR_INVALID_HANDLE`).

Fail-closed: if isolation is requested and cannot be established, this module
raises `ProcessTreeIsolationError`.  There is deliberately no fallback to
running the child unisolated -- the P1 rule is "失败不降级为全权限".
"""

from __future__ import annotations

import ctypes
import os
import sys
from typing import TYPE_CHECKING

if TYPE_CHECKING:  # pragma: no cover - annotation-only import
    from collections.abc import Mapping

#: True only where the Job Object API exists.  The module imports cleanly
#: everywhere; off Windows every entry point raises `ProcessTreeIsolationError`
#: with a `NOT_SUPPORTED` reason instead of silently doing nothing.
ISOLATION_SUPPORTED = sys.platform == "win32"

#: Configuration surface for the command-execution boundary (P1 wiring).
#:
#:   auto     (default) require isolation wherever the platform can provide it
#:   require  require isolation and treat its absence as a hard failure
#:   off      do not isolate -- an explicit, auditable opt-out
#:
#: `auto` resolves to `require` on Windows and to `off` elsewhere, so the
#: product keeps working on platforms with no Job Object API without ever
#: claiming an isolation it does not have.  `off` is the ONLY way to get an
#: unisolated child, so turning the boundary off is always a deliberate act
#: rather than a silent degradation.
ISOLATION_ENV_VAR = "VERITAS_COMMAND_ISOLATION"
ISOLATION_MODES = ("auto", "require", "off")


class IsolationPolicyError(ValueError):
    """The configured isolation mode is not one of `ISOLATION_MODES`."""


def isolation_mode(environ: "Mapping[str, str] | None" = None) -> str:
    source = os.environ if environ is None else environ
    raw = (source.get(ISOLATION_ENV_VAR) or "auto").strip().lower()
    if raw not in ISOLATION_MODES:
        raise IsolationPolicyError(
            f"{ISOLATION_ENV_VAR}={raw!r} is not one of {ISOLATION_MODES}"
        )
    return raw


def isolation_required(environ: "Mapping[str, str] | None" = None) -> bool:
    """Whether a command execution MUST be placed in a job object.

    `require` returns True even on a platform that cannot honour it: the caller
    then fails closed instead of running unisolated.  That is the point --
    "this platform cannot isolate" must be a refusal, never a downgrade.
    """
    mode = isolation_mode(environ)
    if mode == "off":
        return False
    if mode == "require":
        return True
    return ISOLATION_SUPPORTED

# CreateProcess creation flag (winbase.h).  `subprocess` does not re-export it.
CREATE_SUSPENDED = 0x00000004

# JOBOBJECTINFOCLASS value naming JOBOBJECT_EXTENDED_LIMIT_INFORMATION (winnt.h).
_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS = 9

# JOBOBJECT_BASIC_LIMIT_INFORMATION.LimitFlags (winnt.h).
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000

# OpenProcess access rights (winnt.h).
_PROCESS_TERMINATE = 0x0001
_PROCESS_SET_QUOTA = 0x0100

# Thread access right and Toolhelp32 snapshot flag (winnt.h / tlhelp32.h).
_THREAD_SUSPEND_RESUME = 0x0002
_TH32CS_SNAPTHREAD = 0x00000004


class ProcessTreeIsolationError(RuntimeError):
    """Isolation was requested and could not be established.

    Callers must treat this as fatal.  Continuing without the job would hand the
    child exactly the permissions the isolation exists to remove, which is the
    "silently degrade to full permissions" failure the P1 plan forbids.
    """


def _require_supported() -> None:
    if not ISOLATION_SUPPORTED:
        raise ProcessTreeIsolationError(
            f"NOT_SUPPORTED: Windows Job Objects are not available on platform {sys.platform!r}"
        )


if ISOLATION_SUPPORTED:
    from ctypes import wintypes

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

    class _IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_ulonglong),
            ("WriteOperationCount", ctypes.c_ulonglong),
            ("OtherOperationCount", ctypes.c_ulonglong),
            ("ReadTransferCount", ctypes.c_ulonglong),
            ("WriteTransferCount", ctypes.c_ulonglong),
            ("OtherTransferCount", ctypes.c_ulonglong),
        ]

    class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", _IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    class _THREADENTRY32(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ThreadID", wintypes.DWORD),
            ("th32OwnerProcessID", wintypes.DWORD),
            ("tpBasePri", wintypes.LONG),
            ("tpDeltaPri", wintypes.LONG),
            ("dwFlags", wintypes.DWORD),
        ]

    _kernel32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
    _kernel32.CreateJobObjectW.restype = wintypes.HANDLE

    _kernel32.SetInformationJobObject.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        wintypes.LPVOID,
        wintypes.DWORD,
    ]
    _kernel32.SetInformationJobObject.restype = wintypes.BOOL

    _kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    _kernel32.AssignProcessToJobObject.restype = wintypes.BOOL

    _kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
    _kernel32.TerminateJobObject.restype = wintypes.BOOL

    _kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _kernel32.OpenProcess.restype = wintypes.HANDLE

    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL

    _kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    _kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE

    _kernel32.Thread32First.argtypes = [wintypes.HANDLE, ctypes.POINTER(_THREADENTRY32)]
    _kernel32.Thread32First.restype = wintypes.BOOL

    _kernel32.Thread32Next.argtypes = [wintypes.HANDLE, ctypes.POINTER(_THREADENTRY32)]
    _kernel32.Thread32Next.restype = wintypes.BOOL

    _kernel32.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _kernel32.OpenThread.restype = wintypes.HANDLE

    _kernel32.ResumeThread.argtypes = [wintypes.HANDLE]
    _kernel32.ResumeThread.restype = wintypes.DWORD

else:  # pragma: no cover - only reached off Windows
    _kernel32 = None
    _INVALID_HANDLE_VALUE = -1


class JobObject:
    """An anonymous Job Object whose tree dies when the handle is closed.

    Use it as a context manager::

        with create_job_object() as job:
            process = Popen(argv, creationflags=CREATE_SUSPENDED)
            job.assign(process.pid)
            resume_process(process.pid)
        # <- closing the job terminated every process that was in it
    """

    def __init__(self, handle: int) -> None:
        self._handle = handle
        self._closed = False

    @property
    def handle(self) -> int:
        return self._handle

    def assign(self, pid: int) -> None:
        """Associate the process `pid` with this job.

        Raises `ProcessTreeIsolationError` if the process cannot be opened or
        the assignment is refused (for example when an outer job in the chain
        has UI limits set, which makes nesting illegal -- see the feasibility
        report section 4.2).
        """
        _require_supported()
        if self._closed:
            raise ProcessTreeIsolationError("job object is already closed")
        ctypes.set_last_error(0)
        process_handle = _kernel32.OpenProcess(
            _PROCESS_SET_QUOTA | _PROCESS_TERMINATE, False, pid
        )
        if not process_handle:
            raise ProcessTreeIsolationError(
                f"OpenProcess(pid={pid}) failed: winerror={ctypes.get_last_error()}"
            )
        try:
            ctypes.set_last_error(0)
            if not _kernel32.AssignProcessToJobObject(self._handle, process_handle):
                raise ProcessTreeIsolationError(
                    f"AssignProcessToJobObject(pid={pid}) failed: "
                    f"winerror={ctypes.get_last_error()}"
                )
        finally:
            _kernel32.CloseHandle(process_handle)

    def terminate(self) -> None:
        """Kill every process in the job.  Used on the timeout path."""
        _require_supported()
        if self._closed:
            return
        ctypes.set_last_error(0)
        if not _kernel32.TerminateJobObject(self._handle, 1):
            raise ProcessTreeIsolationError(
                f"TerminateJobObject failed: winerror={ctypes.get_last_error()}"
            )

    def close(self) -> None:
        """Drop our handle.  With KILL_ON_JOB_CLOSE this terminates the tree."""
        _require_supported()
        if self._closed:
            return
        self._closed = True
        _kernel32.CloseHandle(self._handle)

    def __enter__(self) -> "JobObject":
        return self

    def __exit__(self, *_exc_info: object) -> bool:
        self.close()
        return False


def create_job_object() -> JobObject:
    """Create an anonymous job limited to `KILL_ON_JOB_CLOSE`.

    This is the single factory that `subprocess_util.run_bounded(isolate=True)`
    goes through, so a test can replace it to exercise the fail-closed path.

    Note what is *not* set: no `BREAKAWAY_OK`, no `SILENT_BREAKAWAY_OK` (a child
    must not be able to leave), and no `ACTIVE_PROCESS` limit (legitimate
    multi-process commands must still run).
    """
    _require_supported()
    ctypes.set_last_error(0)
    handle = _kernel32.CreateJobObjectW(None, None)
    if not handle:
        raise ProcessTreeIsolationError(
            f"CreateJobObjectW failed: winerror={ctypes.get_last_error()}"
        )
    job = JobObject(handle)
    try:
        limits = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        ctypes.set_last_error(0)
        if not _kernel32.SetInformationJobObject(
            handle,
            _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
            ctypes.byref(limits),
            ctypes.sizeof(limits),
        ):
            raise ProcessTreeIsolationError(
                f"SetInformationJobObject(KILL_ON_JOB_CLOSE) failed: "
                f"winerror={ctypes.get_last_error()}"
            )
    except BaseException:
        job.close()
        raise
    return job


def resume_process(pid: int) -> int:
    """Resume every thread of a process started with `CREATE_SUSPENDED`.

    `subprocess.Popen` closes the thread handle that `CreateProcessW` returned,
    so a suspended child launched through Popen cannot be resumed through Popen.
    Toolhelp32 supplies the thread ids and `OpenThread(THREAD_SUSPEND_RESUME)` +
    `ResumeThread` starts the process.  A suspended process has exactly one
    thread before it runs, so "all threads owned by pid" is the main thread.

    Returns the number of threads resumed; raises if none could be resumed,
    because a child that never starts would hang until the timeout.
    """
    _require_supported()
    ctypes.set_last_error(0)
    snapshot = _kernel32.CreateToolhelp32Snapshot(_TH32CS_SNAPTHREAD, 0)
    if not snapshot or snapshot == _INVALID_HANDLE_VALUE:
        raise ProcessTreeIsolationError(
            f"CreateToolhelp32Snapshot failed: winerror={ctypes.get_last_error()}"
        )
    resumed = 0
    try:
        entry = _THREADENTRY32()
        entry.dwSize = ctypes.sizeof(_THREADENTRY32)
        ctypes.set_last_error(0)
        more = _kernel32.Thread32First(snapshot, ctypes.byref(entry))
        while more:
            if entry.th32OwnerProcessID == pid:
                ctypes.set_last_error(0)
                thread_handle = _kernel32.OpenThread(
                    _THREAD_SUSPEND_RESUME, False, entry.th32ThreadID
                )
                if thread_handle:
                    ctypes.set_last_error(0)
                    if _kernel32.ResumeThread(thread_handle) != 0xFFFFFFFF:
                        resumed += 1
                    _kernel32.CloseHandle(thread_handle)
            ctypes.set_last_error(0)
            more = _kernel32.Thread32Next(snapshot, ctypes.byref(entry))
    finally:
        _kernel32.CloseHandle(snapshot)
    if not resumed:
        raise ProcessTreeIsolationError(
            f"no resumable thread found for suspended pid={pid}"
        )
    return resumed
