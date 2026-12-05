"""Bounded metadata probes for TB-M4.

This subpackage owns the probe allowlist, fixed argv construction, bounded
subprocess execution, timeout handling, direct-child cleanup, stdout/stderr
capture bounds, forced UTF-8 handling, environment-NAME allowlisting, redaction,
and availability mapping.

It does NOT own user-task execution, arbitrary command execution, MCP
``tools/call``, permission decisions, the snapshot builder, or the CLI scan.
The only public execution entry point is :func:`run_probe`, which accepts a
bounded :class:`ProbeSpec` — never a raw command string.

The root ``toolbridge.__all__`` allowlist (M0/T5) is deliberately UNCHANGED.
"""

from ._process import SanitizedCapture, SecretGuardReason
from .redact import (
    REDACTION_PLACEHOLDER_PREFIX,
    SECRET_PATTERNS,
    RedactionResult,
    SecretPattern,
    detect_secret_classes,
    redact_text,
)
from .runner import ProbeExecution, run_probe
from .spec import (
    BUILTIN_PROBE_IDS,
    BUILTIN_VERSION_PROBE_ARGV,
    DEFAULT_ENV_NAME_ALLOWLIST,
    DEFAULT_PROBE_TIMEOUT_SECONDS,
    MAX_PROBE_TIMEOUT_SECONDS,
    MCP_HANDSHAKE_PROBE_ID,
    PROBE_OUTPUT_CAP_BYTES,
    ProbeSpec,
    build_child_env,
    builtin_probe_spec,
    forwarded_values,
    is_known_probe_id,
    mcp_probe_spec,
    neutral_cwd,
)

__all__ = [
    "BUILTIN_PROBE_IDS",
    "BUILTIN_VERSION_PROBE_ARGV",
    "DEFAULT_ENV_NAME_ALLOWLIST",
    "DEFAULT_PROBE_TIMEOUT_SECONDS",
    "MAX_PROBE_TIMEOUT_SECONDS",
    "MCP_HANDSHAKE_PROBE_ID",
    "PROBE_OUTPUT_CAP_BYTES",
    "REDACTION_PLACEHOLDER_PREFIX",
    "SECRET_PATTERNS",
    "ProbeExecution",
    "ProbeSpec",
    "RedactionResult",
    "SanitizedCapture",
    "SecretGuardReason",
    "SecretPattern",
    "build_child_env",
    "builtin_probe_spec",
    "detect_secret_classes",
    "forwarded_values",
    "is_known_probe_id",
    "mcp_probe_spec",
    "neutral_cwd",
    "redact_text",
    "run_probe",
]
