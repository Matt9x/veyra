"""Private bounded-process plumbing shared by probes and MCP discovery.

Not part of the public surface: the public execution entry point is
:func:`toolbridge.probes.runner.run_probe`, which requires a bounded
:class:`~toolbridge.probes.spec.ProbeSpec`. Nothing here is exported from the
probes package ``__all__``.

One implementation of the frozen process policy (no shell, scrubbed env,
neutral cwd, bounded timeout, bounded capture, forced UTF-8, redaction before
exposure, direct-child cleanup) serves both the version probes and the MCP
stdio handshake.

Capture is *cooperative*: every read is preceded by a non-destructive
availability probe, so a reader thread never blocks indefinitely. That matters
because terminating the direct child does not always close the pipe — a wrapper
or surviving grandchild can keep the write end open (the residual risk in
TEST_PLAN A5). Without this, each timed-out probe would abandon two blocked
threads forever.
"""

from __future__ import annotations

import os
import signal
import subprocess
import threading
import time
from enum import Enum
from typing import Any, NamedTuple

from pydantic import Field

from toolbridge.domain.models import FrozenDomainModel

from .redact import redact_text
from .spec import PROBE_OUTPUT_CAP_BYTES

POLL_INTERVAL_SECONDS = 0.005
DRAIN_CHUNK_BYTES = 64 * 1024
CAPTURE_JOIN_GRACE_SECONDS = 2.0
REAP_GRACE_SECONDS = 5.0

if os.name == "nt":  # pragma: no cover - platform specific
    import ctypes
    import msvcrt
    from ctypes import wintypes

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _PeekNamedPipe = _kernel32.PeekNamedPipe
    _PeekNamedPipe.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    _PeekNamedPipe.restype = wintypes.BOOL
else:  # pragma: no cover - platform specific
    import select


class SecretGuardReason(str, Enum):
    """Why SECRET_GUARD was raised for one captured stream.

    Exactly the two states SECURITY §2 names — content that could not be safely
    redacted. Capture *incompleteness* (the reader did not observe a natural EOF)
    is a diagnostic completeness fact, reported through
    :attr:`SanitizedCapture.complete`, and is deliberately NOT a guard reason:
    the completeness flag is decided by a race against child termination, and a
    scheduling observation must never be classified as a security fact.
    """

    BINARY = "BINARY"
    OVERSIZED = "OVERSIZED"


class SanitizedCapture(FrozenDomainModel):
    """One captured stream, already redaction-scanned inside the runner.

    No unredacted copy of any capture is ever retained.

    ``secret_guard`` marks content that could not be *proven* free of a secret,
    and is raised in exactly two cases:

    * ``BINARY`` — content could not be safely redacted, so ``text`` is withheld
      entirely (``excluded`` is true).
    * ``OVERSIZED`` — the capture hit the frozen 64 KiB bound. The retained
      prefix is redacted and kept so diagnostics survive, but the discarded tail
      was never scanned, so SECRET_GUARD is raised and M5 must flag it at export.

    ``complete`` is separate, diagnostic evidence: it is false when the stream
    ended without a natural EOF (the child was terminated before the reader
    observed the pipe closing). Everything that *was* read is still fully
    redacted, so an incomplete capture raises no guard and never blocks an
    export. It is reported in the RunReport and is not part of the snapshot.

    M4 does not implement final export. It surfaces the guard state explicitly so
    M5 can fail closed rather than silently drop it.
    """

    stream: str = Field(min_length=1)
    text: str = ""
    truncated: bool = False
    complete: bool = True
    redacted: bool = False
    pattern_classes: tuple[str, ...] = ()
    secret_guard: bool = False
    guard_reason: SecretGuardReason | None = None
    excluded: bool = False


class CaptureChannel(NamedTuple):
    """A live bounded capture reader."""

    thread: threading.Thread
    holder: dict[str, Any]
    stop: threading.Event


def spawn_bounded(
    argv: tuple[str, ...],
    child_env: dict[str, str],
    cwd: str,
    *,
    stdin_pipe: bool,
) -> subprocess.Popen:
    """Spawn one child under the frozen bounded policy. Never a shell."""

    kwargs: dict[str, Any] = {
        "args": list(argv),
        "shell": False,
        "stdin": subprocess.PIPE if stdin_pipe else subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "env": child_env,
        "cwd": cwd,
        "close_fds": True,
    }
    if os.name == "nt":
        kwargs["creationflags"] = (
            subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW
        )
    else:
        kwargs["start_new_session"] = True
    return subprocess.Popen(**kwargs)


def peek_stream(fd: int) -> tuple[str, int]:
    """Report whether ``fd`` has data, is idle, or has reached EOF.

    Purely observational: unlike ``os.set_blocking``, this never changes the pipe
    mode, so the child's own writes are unaffected. Returns ``("data", n)`` when
    ``n`` bytes can be read without blocking, ``("idle", 0)`` when nothing is
    available yet, and ``("eof", 0)`` when every write handle is closed.
    """

    if os.name == "nt":
        handle = msvcrt.get_osfhandle(fd)
        if handle == -1:
            return "eof", 0
        available = wintypes.DWORD(0)
        ok = _PeekNamedPipe(
            wintypes.HANDLE(handle),
            None,
            0,
            None,
            ctypes.byref(available),
            None,
        )
        if not ok:
            # ERROR_BROKEN_PIPE (109) or an invalid handle: no writer remains.
            return "eof", 0
        return ("data", int(available.value)) if available.value else ("idle", 0)

    try:
        readable, _, _ = select.select([fd], [], [], 0)
    except (OSError, ValueError):
        return "eof", 0
    return ("data", 0) if readable else ("idle", 0)


def _capture_into(fd: int, holder: dict[str, Any], stop: threading.Event) -> None:
    """Accumulate a bounded capture without ever blocking indefinitely."""

    cap = PROBE_OUTPUT_CAP_BYTES
    chunks: list[bytes] = []
    total = 0
    truncated = False
    reached_eof = False
    try:
        while True:
            state, available = peek_stream(fd)
            if state == "eof":
                reached_eof = True
                break
            if state == "idle":
                if stop.is_set():
                    break
                time.sleep(POLL_INTERVAL_SECONDS)
                continue

            want = DRAIN_CHUNK_BYTES if available <= 0 else min(available, DRAIN_CHUNK_BYTES)
            try:
                chunk = os.read(fd, want)
            except BlockingIOError:
                continue
            except (OSError, ValueError):
                break
            if not chunk:
                reached_eof = True
                break

            if total < cap:
                take = chunk[: cap - total]
                if take:
                    chunks.append(take)
                    total += len(take)
                if len(chunk) > len(take):
                    truncated = True
            else:
                truncated = True
    except (OSError, ValueError):
        pass
    finally:
        holder["data"] = b"".join(chunks)
        holder["truncated"] = truncated
        holder["eof"] = reached_eof


def start_capture(stream: Any) -> CaptureChannel:
    """Start a bounded, cooperative reader thread for one pipe."""

    fd = stream.fileno()
    holder: dict[str, Any] = {}
    stop = threading.Event()
    thread = threading.Thread(
        target=_capture_into,
        args=(fd, holder, stop),
        name="tb-m4-capture",
        daemon=True,
    )
    thread.start()
    return CaptureChannel(thread=thread, holder=holder, stop=stop)


def stop_captures(channels: tuple[CaptureChannel, ...] | list[CaptureChannel]) -> None:
    """Signal every reader to finish once the child has been reaped."""

    for channel in channels:
        channel.stop.set()


def join_captures(
    channels: tuple[CaptureChannel, ...] | list[CaptureChannel],
) -> None:
    """Join cooperative readers under a bounded grace.

    Readers poll a non-destructive availability probe, so they exit as soon as
    they are signalled or the pipe closes. The grace is a backstop, not the
    normal path: no reader thread is abandoned.
    """

    deadline = time.monotonic() + CAPTURE_JOIN_GRACE_SECONDS
    for channel in channels:
        channel.thread.join(max(0.0, deadline - time.monotonic()))


def sanitize_capture(
    stream_name: str,
    holder: dict[str, Any],
    *,
    sensitive_values: tuple[str, ...] = (),
) -> SanitizedCapture:
    """Decode, redact, and classify one capture. The only exposure path.

    ``sensitive_values`` are the exact environment values forwarded to the child.
    They are redacted by exact match before any exposure and are never stored in
    a result model.
    """

    raw = holder.get("data")
    if not isinstance(raw, bytes):
        # Nothing was read at all. That is a completeness fact, not a security
        # one: there is no unredacted content to withhold, so no guard is raised.
        return SanitizedCapture(
            stream=stream_name,
            text="",
            truncated=True,
            complete=False,
            secret_guard=False,
            guard_reason=None,
            excluded=True,
        )

    truncated = bool(holder.get("truncated", False))
    complete = bool(holder.get("eof", False))

    if b"\x00" in raw:
        # Binary content cannot be safely redacted: withhold it entirely.
        return SanitizedCapture(
            stream=stream_name,
            text="",
            truncated=truncated,
            complete=complete,
            secret_guard=True,
            guard_reason=SecretGuardReason.BINARY,
            excluded=True,
        )

    decoded = raw.decode("utf-8", errors="replace")
    result = redact_text(decoded, sensitive_values=sensitive_values)

    if not complete:
        # The stream never reached EOF, so completeness cannot be claimed. That
        # is a diagnostic fact about the capture, not a security one: every byte
        # that was read has already been redacted, so no guard is raised and the
        # redacted partial capture is kept for diagnostics.
        return SanitizedCapture(
            stream=stream_name,
            text=result.text,
            truncated=truncated,
            complete=False,
            redacted=result.redacted,
            pattern_classes=result.pattern_classes,
            secret_guard=False,
            guard_reason=None,
            excluded=False,
        )

    if truncated:
        # The discarded tail was never scanned, so the retained prefix cannot be
        # proven secret-free.
        return SanitizedCapture(
            stream=stream_name,
            text=result.text,
            truncated=True,
            complete=True,
            redacted=result.redacted,
            pattern_classes=result.pattern_classes,
            secret_guard=True,
            guard_reason=SecretGuardReason.OVERSIZED,
            excluded=False,
        )

    return SanitizedCapture(
        stream=stream_name,
        text=result.text,
        truncated=False,
        complete=True,
        redacted=result.redacted,
        pattern_classes=result.pattern_classes,
        secret_guard=False,
        guard_reason=None,
        excluded=False,
    )


def signal_process_group(proc: subprocess.Popen) -> bool:
    """Best-effort POSIX process-group termination.

    On Windows the frozen mechanism is ``CREATE_NEW_PROCESS_GROUP`` at creation
    plus direct-child terminate/kill; arbitrary descendant containment is NOT
    claimed (TEST_PLAN A5 documents the residual grandchild risk).
    """

    if os.name == "posix" and hasattr(os, "killpg"):
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            return True
        except (OSError, ProcessLookupError):
            return False
    return False


def terminate_and_reap(proc: subprocess.Popen) -> None:
    """Terminate the direct child and reap it so no orphan of ours is left."""

    signal_process_group(proc)
    if proc.poll() is None:
        try:
            proc.terminate()
        except OSError:
            pass
    try:
        proc.wait(timeout=REAP_GRACE_SECONDS)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        proc.kill()
    except OSError:
        pass
    try:
        proc.wait(timeout=REAP_GRACE_SECONDS)
    except subprocess.TimeoutExpired:
        # The direct child could not be reaped in time; the caller must not
        # report this as a success, and it will not.
        pass


__all__ = [
    "CaptureChannel",
    "SanitizedCapture",
    "SecretGuardReason",
    "join_captures",
    "peek_stream",
    "sanitize_capture",
    "signal_process_group",
    "spawn_bounded",
    "start_capture",
    "stop_captures",
    "terminate_and_reap",
]
