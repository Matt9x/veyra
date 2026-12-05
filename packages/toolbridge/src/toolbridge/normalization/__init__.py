"""Deterministic schema normalization for TB-M2.

This subpackage owns input classification, declared-JSON parsing, recursive
supported-keyword inspection, deterministic normalization, status assignment,
unsupported-keyword evidence, bound diagnostics, and ``normalization_version``
stamping.

The root ``toolbridge.__all__`` allowlist (M0/T5) is deliberately UNCHANGED:
this surface is importable as ``toolbridge.normalization`` only.
"""

from .inspect import (
    SUPPORTED_KEYWORDS,
    SUPPORTED_TYPES,
    DeclaredJsonError,
    InputCategory,
    InspectionOutcome,
    classify_input,
    inspect_schema,
    join_pointer,
    json_pointer_escape,
    parse_declared_json,
)
from .normalize import (
    NormalizationResult,
    NormalizedToolSchema,
    normalize_schema,
)

__all__ = [
    "SUPPORTED_KEYWORDS",
    "SUPPORTED_TYPES",
    "DeclaredJsonError",
    "InputCategory",
    "InspectionOutcome",
    "NormalizationResult",
    "NormalizedToolSchema",
    "classify_input",
    "inspect_schema",
    "join_pointer",
    "json_pointer_escape",
    "normalize_schema",
    "parse_declared_json",
]
