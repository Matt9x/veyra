"""Deterministic snapshot serialization and local diagnostics for TB-M5.

This subpackage owns the v0.1 product output: the canonical ``RegistrySnapshot``,
its non-self-referential digest and verification contract, the fail-closed
export gate, and the local-only ``RunReport``.

It does **not** own source discovery, probing, schema normalization, registry
indexing, ranking or tool selection (never in v0.1), or CLI argument handling.

It deliberately does NOT import ``toolbridge.probes``: the guard reason
vocabulary is carried as plain frozen strings so the dependency direction stays
``snapshot ──► registry, domain`` (ARCHITECTURE §1).

The root ``toolbridge.__all__`` allowlist (M0/T5) is deliberately UNCHANGED:
this surface is importable as ``toolbridge.snapshot`` only.
"""

from .builder import (
    PER_SOURCE_TOOL_LIMIT,
    SECRET_GUARD_REASONS,
    TOTAL_TOOL_LIMIT,
    RegistrySnapshot,
    SnapshotBuildContext,
    SnapshotProbeEvidence,
    SnapshotProbeRecord,
    SnapshotSourceEvidence,
    SnapshotSourceRecord,
    build_snapshot,
)
from .canonical import (
    SNAPSHOT_DIGEST_FIELD,
    SNAPSHOT_DIGEST_PREFIX,
    SNAPSHOT_FILE_TRAILING_BYTES,
    SnapshotExportRejected,
    VerificationResult,
    VerifyStatus,
    canonical_json_bytes,
    compute_snapshot_digest,
    export_snapshot,
    semantic_payload,
    snapshot_file_bytes,
    verify_snapshot,
    verify_snapshot_payload,
)
from .runreport import (
    RunReport,
    RunReportBoundarySource,
    RunReportBoundarySummary,
    RunReportCapture,
    RunReportCounts,
    RunReportRun,
    RunReportSource,
    RunReportTool,
    write_run_report,
)

__all__ = [
    "PER_SOURCE_TOOL_LIMIT",
    "SNAPSHOT_DIGEST_FIELD",
    "SNAPSHOT_DIGEST_PREFIX",
    "SNAPSHOT_FILE_TRAILING_BYTES",
    "SECRET_GUARD_REASONS",
    "TOTAL_TOOL_LIMIT",
    "RegistrySnapshot",
    "RunReport",
    "RunReportBoundarySource",
    "RunReportBoundarySummary",
    "RunReportCapture",
    "RunReportCounts",
    "RunReportRun",
    "RunReportSource",
    "RunReportTool",
    "SnapshotBuildContext",
    "SnapshotExportRejected",
    "SnapshotProbeEvidence",
    "SnapshotProbeRecord",
    "SnapshotSourceEvidence",
    "SnapshotSourceRecord",
    "VerificationResult",
    "VerifyStatus",
    "build_snapshot",
    "canonical_json_bytes",
    "compute_snapshot_digest",
    "export_snapshot",
    "semantic_payload",
    "snapshot_file_bytes",
    "verify_snapshot",
    "verify_snapshot_payload",
    "write_run_report",
]
