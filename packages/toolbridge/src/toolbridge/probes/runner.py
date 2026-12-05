"""Bounded metadata probe execution (TB-M4-002).

``run_probe`` is the only public execution entry point and it accepts exactly the
frozen built-in *version* probes. The operator-configured MCP argv is NOT
reachable through it: that command is executable only via
``toolbridge.sources.discover_mcp_tools``.

The capability is deliberately narrow: fixed argv, no shell, scrubbed
environment, neutral working directory, bounded timeout, bounded output, forced
UTF-8, redaction before any capture leaves this module, and direct-child
cleanup. It cannot execute a user task, approve or deny anything, or declare
DONE.
"""

from __future__ import annotations

import subprocess

from pydantic import Field

from toolbridge.domain.errors import DomainError, ErrorCode
from toolbridge.domain.models import (
    AvailabilityReason,
    AvailabilityStatus,
    FrozenDomainModel,
    ProbeResult,
)

from ._process import (
    SanitizedCapture,
    join_captures,
    sanitize_capture,
    spawn_bounded,
    start_capture,
    stop_captures,
    terminate_and_reap,
)
from .spec import (
    BUILTIN_VERSION_PROBE_ARGV,
    MCP_HANDSHAKE_PROBE_ID,
    ProbeSpec,
    build_child_env,
    forwarded_values,
    neutral_cwd,
)


class ProbeExecution(FrozenDomainModel):
    """M4-local execution diagnostic. Not part of the snapshot contract.

    The snapshot-safe part is ``probe_result`` alone; everything else here is
    private, non-authoritative detail intended for the M5 RunReport. No raw
    output, duration, argv, environment value, or working directory is exposed
    through ``probe_result``.
    """

    probe_result: ProbeResult
    stdout: SanitizedCapture
    stderr: SanitizedCapture
    secret_guard: bool = False
    timed_out: bool = False
    launch_failed: bool = False


def _result(
    spec: ProbeSpec,
    status: AvailabilityStatus,
    reason: AvailabilityReason,
    *,
    exit_code: int | None,
    stdout: SanitizedCapture,
    stderr: SanitizedCapture,
) -> ProbeResult:
    return ProbeResult(
        probe_id=spec.probe_id,
        availability_status=status,
        reason=reason,
        exit_code=exit_code,
        stdout_truncated=stdout.truncated,
        stderr_truncated=stderr.truncated,
        redacted=stdout.redacted or stderr.redacted,
    )


def _never_launched(
    spec: ProbeSpec,
    status: AvailabilityStatus,
    reason: AvailabilityReason,
) -> ProbeExecution:
    empty_out = SanitizedCapture(stream="stdout")
    empty_err = SanitizedCapture(stream="stderr")
    return ProbeExecution(
        probe_result=_result(
            spec, status, reason, exit_code=None, stdout=empty_out, stderr=empty_err
        ),
        stdout=empty_out,
        stderr=empty_err,
        launch_failed=True,
    )


def _execute_bounded(spec: ProbeSpec) -> ProbeExecution:
    """Run one bounded argv under the frozen probe policy.

    Private seam: callers outside this module reach it only through
    :func:`run_probe` (built-in version probes) or
    :func:`toolbridge.sources.discover_mcp_tools` (the operator-configured MCP
    server). Tests exercise it directly instead of weakening the public
    contract.
    """

    child_env = build_child_env(spec.env_names)
    # The forwarded values are transient: they exist only to scrub captured
    # output and are never stored in any result model.
    sensitive_values = forwarded_values(child_env)
    cwd = neutral_cwd()

    try:
        proc = spawn_bounded(spec.argv, child_env, cwd, stdin_pipe=False)
    except FileNotFoundError:
        # Executable could not be resolved. DOMAIN_MODEL §6 maps "probe missing"
        # to UNKNOWN — never AVAILABLE, and never auto-installed.
        return _never_launched(
            spec, AvailabilityStatus.UNKNOWN, AvailabilityReason.PROBE_MISSING
        )
    except OSError:
        return _never_launched(
            spec, AvailabilityStatus.UNAVAILABLE, AvailabilityReason.PROBE_FAILED
        )

    out_channel = start_capture(proc.stdout)
    err_channel = start_capture(proc.stderr)
    channels = (out_channel, err_channel)

    timed_out = False
    try:
        proc.wait(timeout=spec.timeout_seconds)
    except subprocess.TimeoutExpired:
        timed_out = True
    finally:
        if timed_out or proc.poll() is None:
            terminate_and_reap(proc)
        stop_captures(channels)
        join_captures(channels)

    stdout = sanitize_capture(
        "stdout", out_channel.holder, sensitive_values=sensitive_values
    )
    stderr = sanitize_capture(
        "stderr", err_channel.holder, sensitive_values=sensitive_values
    )
    secret_guard = stdout.secret_guard or stderr.secret_guard
    exit_code = proc.returncode

    if timed_out:
        status, reason = AvailabilityStatus.UNAVAILABLE, AvailabilityReason.PROBE_TIMEOUT
    elif exit_code != 0:
        status, reason = AvailabilityStatus.UNAVAILABLE, AvailabilityReason.PROBE_FAILED
    elif secret_guard or stdout.truncated or stderr.truncated:
        status, reason = AvailabilityStatus.DEGRADED, AvailabilityReason.PROBE_PARTIAL
    elif not (stdout.text.strip() or stderr.text.strip()):
        # Exit 0 with no usable evidence is a partial success, not AVAILABLE.
        status, reason = AvailabilityStatus.DEGRADED, AvailabilityReason.PROBE_PARTIAL
    else:
        status, reason = AvailabilityStatus.AVAILABLE, AvailabilityReason.PROBE_OK

    return ProbeExecution(
        probe_result=_result(
            spec, status, reason, exit_code=exit_code, stdout=stdout, stderr=stderr
        ),
        stdout=stdout,
        stderr=stderr,
        secret_guard=secret_guard,
        timed_out=timed_out,
        launch_failed=False,
    )


def run_probe(spec: ProbeSpec) -> ProbeExecution:
    """Execute one built-in *version* probe and return its evidence.

    Rejects the operator-configured MCP handshake: that argv is executable only
    through the MCP discovery entry point, never as a generic bounded command.

    Never fails open: the only path to ``AVAILABLE`` is a clean, complete,
    non-secret-guarded exit-0 run.
    """

    if spec.probe_id == MCP_HANDSHAKE_PROBE_ID:
        raise DomainError(
            ErrorCode.CONFIG_INVALID,
            "mcp/handshake is not executable through run_probe; use "
            "toolbridge.sources.discover_mcp_tools",
        )
    if spec.probe_id not in BUILTIN_VERSION_PROBE_ARGV:
        raise DomainError(
            ErrorCode.CONFIG_INVALID,
            f"{spec.probe_id!r} is not an executable built-in version probe",
        )

    return _execute_bounded(spec)


__all__ = [
    "ProbeExecution",
    "SanitizedCapture",
    "run_probe",
]
