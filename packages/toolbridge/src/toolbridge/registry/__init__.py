"""Deterministic capability registry for TB-M3.

This subpackage owns registry insertion, deterministic deduplication, the frozen
capability vocabulary, capability indexing, UNMAPPED capability evidence,
deterministic registry queries, and source/tool registry failure containment.

It does **not** own schema normalization (M2), probes or MCP discovery (M4), the
snapshot builder or CLI scan orchestration (M5), ranking, or best-tool selection
(never in v0.1).

The root ``toolbridge.__all__`` allowlist (M0/T5) is deliberately UNCHANGED:
this surface is importable as ``toolbridge.registry`` only.
"""

from .registry import (
    CapabilityRegistry,
    IssueScope,
    RegistryIssue,
    SourceKey,
    SourceStatus,
    SourceStatusRecord,
    UnmappedCapability,
)
from .vocabulary import (
    CAPABILITY_VOCABULARY,
    KNOWN_CAPABILITIES,
    canonical_capability,
    is_known_capability,
)

__all__ = [
    "CAPABILITY_VOCABULARY",
    "KNOWN_CAPABILITIES",
    "CapabilityRegistry",
    "IssueScope",
    "RegistryIssue",
    "SourceKey",
    "SourceStatus",
    "SourceStatusRecord",
    "UnmappedCapability",
    "canonical_capability",
    "is_known_capability",
]
