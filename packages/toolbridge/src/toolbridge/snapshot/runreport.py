"""Local-only diagnostic RunReport (TB-M5-002).

``runreport.json`` is explicitly NOT part of the snapshot contract and is never
exported as authoritative evidence (SNAPSHOT_SPEC §1, DOMAIN_MODEL §9). It is the
one artifact that MAY carry wall-clock data, run ids, absolute paths, resolved
executable paths, and bounded already-sanitized capture text.

It still obeys two absolute rules:

* secret and environment **values** never enter it (SECURITY §2, closure A4);
* a capture whose content was excluded or whose tail was never scanned is never
  written — only already-sanitized, already-bounded text is.

It is written as canonical JSON plus one trailing LF, so it is diffable.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from pydantic import Field

from toolbridge.domain.models import (
    AvailabilityReason,
    AvailabilityStatus,
    FrozenDomainModel,
)
from toolbridge.version import (
    DESCRIPTOR_SCHEMA_VERSION,
    NORMALIZATION_VERSION,
    PACKAGE_VERSION,
    SNAPSHOT_SCHEMA_VERSION,
)

from .canonical import snapshot_file_bytes


class RunReportRun(FrozenDomainModel):
    """Run identity and wall-clock data — forbidden in the snapshot, required here."""

    run_id: str = Field(min_length=1)
    observed_at: str = Field(min_length=1)
    duration_seconds: float = Field(ge=0.0)
    toolbridge_version: str = PACKAGE_VERSION
    descriptor_schema_version: str = DESCRIPTOR_SCHEMA_VERSION
    normalization_version: str = NORMALIZATION_VERSION
    snapshot_schema_version: str = SNAPSHOT_SCHEMA_VERSION
    config_path: str | None = None


class RunReportCounts(FrozenDomainModel):
    configured_sources: int = Field(ge=0)
    final_sources: int = Field(ge=0)
    reported_tools: int = Field(ge=0)
    retained_tools: int = Field(ge=0)


class RunReportBoundarySource(FrozenDomainModel):
    """Per-source before/after counts for the D18 caps.

    These numbers live here and ONLY here: the snapshot carries the issue
    evidence, never the boundary arithmetic.
    """

    source_type: str = Field(min_length=1)
    source_id: str = Field(min_length=1)
    before_count: int = Field(ge=0)
    after_count: int = Field(ge=0)


class RunReportBoundarySummary(FrozenDomainModel):
    reported_total_tools: int = Field(ge=0)
    retained_total_tools: int = Field(ge=0)
    affected_sources: tuple[RunReportBoundarySource, ...] = ()


class RunReportSource(FrozenDomainModel):
    source_type: str = Field(min_length=1)
    source_id: str = Field(min_length=1)
    config_label: str | None = None
    resolved_command_path: str | None = None
    declarations_path: str | None = None
    probe_id: str | None = None
    availability_status: AvailabilityStatus = AvailabilityStatus.UNKNOWN
    reason: AvailabilityReason = AvailabilityReason.NOT_PROBED
    duration_seconds: float = Field(default=0.0, ge=0.0)
    issue_codes: tuple[str, ...] = ()
    tool_count: int = Field(default=0, ge=0)
    unmapped_count: int = Field(default=0, ge=0)
    secret_guard: bool = False
    secret_guard_reasons: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()


class RunReportTool(FrozenDomainModel):
    tool_id: str = Field(min_length=1)
    canonical_name: str = Field(min_length=1)
    source_type: str = Field(min_length=1)
    source_id: str = Field(min_length=1)
    input_normalization_status: str | None = None
    output_normalization_status: str | None = None
    issue_codes: tuple[str, ...] = ()


class RunReportCapture(FrozenDomainModel):
    """One bounded, already-sanitized capture. Never an unredacted original."""

    source_type: str = Field(min_length=1)
    source_id: str = Field(min_length=1)
    stream: str = Field(min_length=1)
    text: str = ""
    truncated: bool = False
    complete: bool = True
    redacted: bool = False
    pattern_classes: tuple[str, ...] = ()
    secret_guard: bool = False
    guard_reason: str | None = None
    excluded: bool = False


class RunReport(FrozenDomainModel):
    """The complete local diagnostic artifact."""

    run: RunReportRun
    counts: RunReportCounts
    boundary_summary: RunReportBoundarySummary
    sources: tuple[RunReportSource, ...] = ()
    tools: tuple[RunReportTool, ...] = ()
    captures: tuple[RunReportCapture, ...] = ()
    errors: tuple[str, ...] = ()

    def to_payload(self) -> dict:
        return self.model_dump(mode="json")


def write_run_report(report: RunReport, path: Path | str) -> Path:
    """Write the RunReport atomically as canonical JSON plus one LF."""

    target = Path(path)
    parent = target.parent if str(target.parent) else Path(".")
    data = snapshot_file_bytes(report.to_payload())

    handle, temporary_name = tempfile.mkstemp(
        dir=str(parent), prefix=f".{target.name}.", suffix=".tmp"
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(data)
        os.replace(temporary, target)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    return target


__all__ = [
    "RunReport",
    "RunReportBoundarySource",
    "RunReportBoundarySummary",
    "RunReportCapture",
    "RunReportCounts",
    "RunReportRun",
    "RunReportSource",
    "RunReportTool",
    "write_run_report",
]
