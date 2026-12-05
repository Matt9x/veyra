"""Structured errors used by the pure ToolBridge domain layer."""

from enum import Enum


class ErrorCode(str, Enum):
    """Frozen v0.1 error vocabulary, including M1 validation errors."""

    SOURCE_UNAVAILABLE = "SOURCE_UNAVAILABLE"
    PROBE_TIMEOUT = "PROBE_TIMEOUT"
    PROBE_FAILED = "PROBE_FAILED"
    SCHEMA_UNSUPPORTED = "SCHEMA_UNSUPPORTED"
    SCHEMA_INVALID = "SCHEMA_INVALID"
    NORMALIZATION_LOSSY = "NORMALIZATION_LOSSY"
    VERSION_UNKNOWN = "VERSION_UNKNOWN"
    PERMISSION_DENIED = "PERMISSION_DENIED"
    PARSE_FAILED = "PARSE_FAILED"
    NAME_INVALID = "NAME_INVALID"
    DUPLICATE_ID = "DUPLICATE_ID"
    BOUND_EXCEEDED = "BOUND_EXCEEDED"
    CONFIG_INVALID = "CONFIG_INVALID"
    INTERNAL_INVARIANT = "INTERNAL_INVARIANT"
    TOOL_ID_MISMATCH = "TOOL_ID_MISMATCH"


class DomainError(ValueError):
    """A domain validation error carrying a stable machine-readable code."""

    def __init__(self, code: ErrorCode, detail: str):
        self.code = code
        self.detail = detail
        super().__init__(f"{code.value}: {detail}")
