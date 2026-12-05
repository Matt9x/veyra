"""Frozen probe specification and built-in allowlist (TB-M4-001).

The allowlist is closed: only the four frozen probe IDs exist, and unknown IDs
are ``CONFIG_INVALID``. Version probes construct a fixed argv; the MCP handshake
probe takes its argv from explicit operator configuration but is still executed
under the same bounded probe policy.

No shell, ever: argv is a sequence of arguments, never a string handed to a
shell, and no ``sh -c`` / ``bash -c`` / ``cmd /c`` / ``powershell -Command``
construction exists anywhere in this package.
"""

from __future__ import annotations

import os
import tempfile
from collections.abc import Mapping

from pydantic import Field, field_validator, model_validator

from toolbridge.domain.errors import DomainError, ErrorCode
from toolbridge.domain.models import FrozenDomainModel

#: Frozen D11 / SECURITY §4 probe policy bounds.
DEFAULT_PROBE_TIMEOUT_SECONDS = 5.0
MAX_PROBE_TIMEOUT_SECONDS = 30.0
PROBE_OUTPUT_CAP_BYTES = 64 * 1024

MCP_HANDSHAKE_PROBE_ID = "mcp/handshake"

#: The complete frozen built-in probe allowlist (D11, API_SPEC §4).
BUILTIN_PROBE_IDS: tuple[str, ...] = (
    "version/git",
    "version/python",
    "version/node",
    MCP_HANDSHAKE_PROBE_ID,
)

#: Fixed argv for the built-in version probes. No interpolation, no shell.
BUILTIN_VERSION_PROBE_ARGV: dict[str, tuple[str, ...]] = {
    "version/git": ("git", "--version"),
    "version/python": ("python", "--version"),
    "version/node": ("node", "--version"),
}

#: The frozen conservative environment NAME allowlist (SECURITY §4).
#: Deliberately minimal: no wildcard forwarding, and the MCP server receives no
#: extra names beyond this set.
DEFAULT_ENV_NAME_ALLOWLIST: tuple[str, ...] = ("PATH", "SYSTEMROOT", "HOME")


def neutral_cwd() -> str:
    """Return a fixed neutral working directory.

    Never the operator's repository, and never recorded in any evidence model.
    """

    return tempfile.gettempdir()


def build_child_env(names: tuple[str, ...]) -> dict[str, str]:
    """Build the minimum child environment from an explicit NAME allowlist.

    Values pass directly from the machine environment to the child process.
    They are never returned to a caller as evidence, never logged, and never
    copied into any ToolDescriptor, Provenance, ProbeResult, registry state,
    error, or exception message — only the child process receives them.
    """

    child_env: dict[str, str] = {}
    for name in names:
        value = os.environ.get(name)
        if value is not None:
            child_env[name] = value
    return child_env


def forwarded_values(child_env: Mapping[str, str]) -> tuple[str, ...]:
    """The exact values forwarded to a child, for redaction only.

    Transient by contract: this collection is never stored in ProbeExecution,
    ProbeResult, McpDiscoveryResult, ToolDescriptor, Provenance, registry state,
    logs, or errors. It exists solely so captured output can be scrubbed of the
    values ToolBridge itself handed to the child.
    """

    return tuple(sorted({value for value in child_env.values() if value}))


def is_known_probe_id(probe_id: object) -> bool:
    """Exact-match membership test for the frozen probe allowlist."""

    return isinstance(probe_id, str) and probe_id in BUILTIN_PROBE_IDS


class ProbeSpec(FrozenDomainModel):
    """Frozen execution contract for one bounded metadata probe.

    The working directory is NOT configurable: v0.1 always runs in the fixed
    neutral directory (SECURITY §4, "never the operator's repo").

    For a built-in version probe, ``argv`` is inseparable from ``probe_id`` —
    the frozen argv is the only accepted value, so a caller cannot smuggle an
    arbitrary program through a version probe id.
    """

    probe_id: str = Field(min_length=1)
    argv: tuple[str, ...]
    timeout_seconds: float = DEFAULT_PROBE_TIMEOUT_SECONDS
    env_names: tuple[str, ...] = DEFAULT_ENV_NAME_ALLOWLIST

    @field_validator("argv", mode="before")
    @classmethod
    def _validate_argv(cls, value: object) -> tuple[str, ...]:
        if value is None:
            raise ValueError("CONFIG_INVALID: argv is required")
        if isinstance(value, str):
            # A single string would invite shell interpretation. Refuse it.
            raise ValueError(
                "CONFIG_INVALID: argv must be a sequence of arguments, never a shell string"
            )
        items = tuple(value)
        if not items:
            raise ValueError("CONFIG_INVALID: argv must not be empty")
        for item in items:
            if not isinstance(item, str) or item == "":
                raise ValueError("CONFIG_INVALID: argv entries must be non-empty strings")
        return items

    @model_validator(mode="after")
    def _pin_builtin_argv(self) -> ProbeSpec:
        frozen = BUILTIN_VERSION_PROBE_ARGV.get(self.probe_id)
        if frozen is not None and self.argv != frozen:
            raise ValueError(
                f"CONFIG_INVALID: {self.probe_id} is a frozen built-in probe; its argv "
                f"is fixed at {list(frozen)!r}"
            )
        return self

    @field_validator("timeout_seconds")
    @classmethod
    def _validate_timeout(cls, value: float) -> float:
        if value <= 0:
            raise ValueError("CONFIG_INVALID: timeout must be positive")
        if value > MAX_PROBE_TIMEOUT_SECONDS:
            raise ValueError(
                f"CONFIG_INVALID: timeout exceeds the frozen hard maximum "
                f"of {MAX_PROBE_TIMEOUT_SECONDS} seconds"
            )
        return float(value)

    @field_validator("env_names", mode="before")
    @classmethod
    def _validate_env_names(cls, value: object) -> tuple[str, ...]:
        if value is None:
            return DEFAULT_ENV_NAME_ALLOWLIST
        if isinstance(value, str):
            raise ValueError("CONFIG_INVALID: env_names must be a collection of names")
        names = tuple(sorted(set(value)))
        for name in names:
            if not isinstance(name, str) or name == "":
                raise ValueError("CONFIG_INVALID: environment names must be non-empty strings")
            if any(ch in name for ch in "*?[]= "):
                raise ValueError(
                    f"CONFIG_INVALID: {name!r} is not a plain environment variable name; "
                    "wildcards are never allowed"
                )
        return names

    @field_validator("probe_id")
    @classmethod
    def _validate_probe_id(cls, value: str) -> str:
        if not is_known_probe_id(value):
            raise ValueError(
                f"CONFIG_INVALID: {value!r} is not a frozen built-in probe id"
            )
        return value


def builtin_probe_spec(
    probe_id: str,
    *,
    timeout_seconds: float | None = None,
    env_names: tuple[str, ...] | None = None,
) -> ProbeSpec:
    """Build the frozen spec for a built-in *version* probe.

    ``mcp/handshake`` is deliberately not constructible here: its argv is
    operator-configured and must go through :func:`mcp_probe_spec`.
    """

    if not is_known_probe_id(probe_id):
        raise DomainError(
            ErrorCode.CONFIG_INVALID,
            f"{probe_id!r} is not a frozen built-in probe id",
        )
    if probe_id == MCP_HANDSHAKE_PROBE_ID:
        raise DomainError(
            ErrorCode.CONFIG_INVALID,
            "mcp/handshake requires an operator-configured argv; use mcp_probe_spec",
        )
    if timeout_seconds is not None and timeout_seconds > MAX_PROBE_TIMEOUT_SECONDS:
        raise DomainError(
            ErrorCode.CONFIG_INVALID,
            f"timeout exceeds the frozen hard maximum of {MAX_PROBE_TIMEOUT_SECONDS} seconds",
        )

    kwargs: dict[str, object] = {"probe_id": probe_id, "argv": BUILTIN_VERSION_PROBE_ARGV[probe_id]}
    if timeout_seconds is not None:
        kwargs["timeout_seconds"] = timeout_seconds
    if env_names is not None:
        kwargs["env_names"] = env_names
    return ProbeSpec(**kwargs)  # type: ignore[arg-type]


def mcp_probe_spec(
    argv: object,
    *,
    timeout_seconds: float | None = None,
    env_names: tuple[str, ...] | None = None,
) -> ProbeSpec:
    """Build the frozen spec for the one operator-configured probe.

    This is the *only* place an externally supplied argv is accepted, and it is
    pinned to ``mcp/handshake``. It is not a generic "run any command" surface:
    the resulting spec is rejected by :func:`run_probe` and can only be executed
    through the MCP discovery entry point.
    """

    if timeout_seconds is not None and timeout_seconds > MAX_PROBE_TIMEOUT_SECONDS:
        raise DomainError(
            ErrorCode.CONFIG_INVALID,
            f"timeout exceeds the frozen hard maximum of {MAX_PROBE_TIMEOUT_SECONDS} seconds",
        )

    kwargs: dict[str, object] = {"probe_id": MCP_HANDSHAKE_PROBE_ID, "argv": argv}
    if timeout_seconds is not None:
        kwargs["timeout_seconds"] = timeout_seconds
    if env_names is not None:
        kwargs["env_names"] = env_names
    return ProbeSpec(**kwargs)  # type: ignore[arg-type]


__all__ = [
    "BUILTIN_PROBE_IDS",
    "BUILTIN_VERSION_PROBE_ARGV",
    "DEFAULT_ENV_NAME_ALLOWLIST",
    "DEFAULT_PROBE_TIMEOUT_SECONDS",
    "MAX_PROBE_TIMEOUT_SECONDS",
    "MCP_HANDSHAKE_PROBE_ID",
    "PROBE_OUTPUT_CAP_BYTES",
    "ProbeSpec",
    "build_child_env",
    "builtin_probe_spec",
    "forwarded_values",
    "is_known_probe_id",
    "mcp_probe_spec",
    "neutral_cwd",
]
