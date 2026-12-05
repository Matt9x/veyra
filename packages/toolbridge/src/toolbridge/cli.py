"""M5 composition root and the v0.1 CLI product surface (TB-M5-003 / TB-M5-004).

This module is the one place that knows the whole pipeline:

    config
      -> sources / probes (bounded, parallel-first)
      -> ToolDescriptor evidence
      -> CapabilityRegistry
      -> SnapshotBuildContext
      -> RegistrySnapshot candidate
      -> SECRET_GUARD export gate
      -> snapshot.json
    plus, separately, runreport.json

It is the composition root, so it may import every layer below it. Every other
layer keeps a one-way downward dependency; the registry in particular is never
made to orchestrate sources or probes.

It adds **no authority**: it does not choose or rank tools, execute a user task,
decide a permission, mutate task authority, or declare DONE. Its output is
evidence for a decision-maker, never a decision.
"""

from __future__ import annotations

import argparse
import shutil
import sys
import time
import uuid
from collections import Counter
from collections.abc import Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from toolbridge.config import (
    CliSourceConfig,
    McpSourceConfig,
    NativeSourceConfig,
    ProviderSourceConfig,
    ScanSettings,
    ToolBridgeConfig,
    load_config,
)
from toolbridge.domain.errors import DomainError, ErrorCode
from toolbridge.domain.models import (
    Availability,
    AvailabilityReason,
    AvailabilityStatus,
    FrozenDomainModel,
    ProbeResult,
    SourceType,
)
from toolbridge.probes import (
    ProbeExecution,
    SanitizedCapture,
    builtin_probe_spec,
    run_probe,
)
from toolbridge.probes.redact import redact_text
from toolbridge.registry import CapabilityRegistry
from toolbridge.snapshot import (
    RegistrySnapshot,
    RunReport,
    RunReportBoundarySource,
    RunReportBoundarySummary,
    RunReportCapture,
    RunReportCounts,
    RunReportRun,
    RunReportSource,
    RunReportTool,
    SnapshotBuildContext,
    SnapshotExportRejected,
    SnapshotProbeEvidence,
    SnapshotSourceEvidence,
    build_snapshot,
    export_snapshot,
    write_run_report,
)
from toolbridge.sources import (
    Sanitizer,
    build_cli_source_descriptors,
    build_native_source_descriptors,
    discover_mcp_tools,
    mcp_server_spec,
)

#: API_SPEC §5 frozen exit codes.
EXIT_OK = 0
EXIT_CONFIG_INVALID = 2
EXIT_INTERNAL_INVARIANT = 3
EXIT_EXPORT_REJECTED = 4

#: D16: a provider section parses, and the scan records that nothing ran.
PROVIDER_NOT_IMPLEMENTED_NOTE = (
    "NOT_IMPLEMENTED: no concrete provider adapter exists in v0.1 (D16)"
)

#: Bounds mirrored from D18 for local evidence only.
MAX_DESCRIPTION_NOTE_CHARS = 120


class ScanOutcome(FrozenDomainModel):
    """Everything one scan produced, in memory.

    ``snapshot`` may carry an unresolved SECRET_GUARD: that is a legal candidate
    state. Only the exported file must be guard-free.
    """

    snapshot: RegistrySnapshot
    run_report: RunReport
    registry: CapabilityRegistry
    export_rejected: bool = False
    export_rejection_reasons: tuple[str, ...] = ()


class _SourceRun:
    """Transient per-source working record. Never evidence, never serialized."""

    __slots__ = (
        "availability",
        "captures",
        "config_label",
        "declared_command_basename",
        "descriptors",
        "duration_seconds",
        "failed",
        "issue_codes",
        "declarations_path",
        "notes",
        "probe_evidence",
        "resolved_command_path",
        "secret_guard_reasons",
        "source_id",
        "source_type",
    )

    def __init__(self, source_type: str, source_id: str) -> None:
        self.source_type = source_type
        self.source_id = source_id
        self.config_label: str | None = None
        self.declared_command_basename: str | None = None
        self.descriptors: tuple = ()
        self.probe_evidence: SnapshotProbeEvidence | None = None
        self.availability = Availability()
        self.failed = False
        self.notes: list[str] = []
        self.resolved_command_path: str | None = None
        #: Resolved native declarations path. RunReport-only (API_SPEC §3).
        self.declarations_path: str | None = None
        self.duration_seconds = 0.0
        self.issue_codes: tuple[str, ...] = ()
        #: The unresolved SECRET_GUARD reasons observed for this source.
        self.secret_guard_reasons: tuple[str, ...] = ()
        self.captures: tuple[SanitizedCapture, ...] = ()

    @property
    def key(self) -> tuple[str, str]:
        return (self.source_type, self.source_id)


def _sanitizer() -> Sanitizer:
    """The single redaction entry point reused by the adapters (SECURITY §2)."""

    def sanitize(text: str) -> str:
        return redact_text(text).text

    return sanitize


def _capture_guard_state(
    captures: Iterable[SanitizedCapture],
) -> tuple[bool, tuple[str, ...]]:
    """Return ``(guard_raised, reasons)`` for one source's captures.

    Only genuine SECRET_GUARD states contribute. Capture *incompleteness* is
    diagnostic evidence carried by ``SanitizedCapture.complete`` and the
    RunReport; M4 does not classify it as a guard (a scheduling observation is
    not a security fact), so it can never reach the export gate.
    """

    raised = False
    reasons: set[str] = set()
    for capture in captures:
        if capture is None:
            continue
        if capture.secret_guard:
            raised = True
        if capture.guard_reason is not None:
            reasons.add(capture.guard_reason.value)
    return raised, tuple(sorted(reasons))


def _require_guard_reason(raised: bool, reasons: tuple[str, ...], where: str) -> None:
    """Fail closed if a guard was raised without a reason to report."""

    if raised and not reasons:
        raise DomainError(
            ErrorCode.INTERNAL_INVARIANT,
            f"SECRET_GUARD was raised for {where} without a guard reason",
        )


def _availability_from(result: ProbeResult) -> Availability:
    return Availability(
        availability_status=result.availability_status, reason=result.reason
    )


def _run_mcp_source(
    source: McpSourceConfig, settings: ScanSettings, sanitize: Sanitizer, run: _SourceRun
) -> None:
    timeout = (
        source.probe_timeout_seconds
        if source.probe_timeout_seconds is not None
        else settings.probe_timeout_seconds
    )
    spec = mcp_server_spec(
        source.source_id,
        source.command,
        timeout_seconds=timeout,
        env_names=source.env_names,
    )
    run.resolved_command_path = shutil.which(source.command[0])

    result = discover_mcp_tools(spec)
    run.descriptors = result.descriptors
    run.probe_evidence = SnapshotProbeEvidence(
        source_type=SourceType.MCP,
        source_id=source.source_id,
        probe_result=result.probe_result,
    )
    run.availability = _availability_from(result.probe_result)
    run.issue_codes = tuple(sorted({code.value for code in result.diagnostics}))

    captures = tuple(
        capture for capture in (result.stderr,) if capture is not None
    )
    run.captures = captures
    raised, reasons = _capture_guard_state(captures)
    _require_guard_reason(raised or result.secret_guard, reasons, run.key)
    run.secret_guard_reasons = reasons
    # ``declared_command_basename`` is CLI-only evidence (DOMAIN_MODEL §2): an
    # MCP source is identified by its configured source_id, and its resolved
    # executable path stays in the RunReport.
    run.declared_command_basename = None


def _run_cli_source(
    source: CliSourceConfig, settings: ScanSettings, sanitize: Sanitizer, run: _SourceRun
) -> None:
    run.declared_command_basename = sanitize(source.command_basename)
    run.resolved_command_path = shutil.which(source.command_basename)

    if source.probe is not None:
        timeout = (
            source.probe_timeout_seconds
            if source.probe_timeout_seconds is not None
            else settings.probe_timeout_seconds
        )
        spec = builtin_probe_spec(
            source.probe, timeout_seconds=timeout, env_names=source.env_names
        )
        execution: ProbeExecution = run_probe(spec)
        result = execution.probe_result
        run.probe_evidence = SnapshotProbeEvidence(
            source_type=SourceType.CLI,
            source_id=source.source_id,
            probe_result=result,
        )
        run.availability = _availability_from(result)
        run.captures = (execution.stdout, execution.stderr)
        raised, reasons = _capture_guard_state(run.captures)
        _require_guard_reason(raised or execution.secret_guard, reasons, run.key)
        run.secret_guard_reasons = reasons

    build = build_cli_source_descriptors(
        source, availability=run.availability, sanitize=sanitize
    )
    run.descriptors = build.descriptors
    run.notes.extend(build.notes)


def _run_native_source(
    source: NativeSourceConfig, settings: ScanSettings, sanitize: Sanitizer, run: _SourceRun
) -> None:
    run.declarations_path = source.declarations_path
    build = build_native_source_descriptors(source, sanitize=sanitize)
    run.descriptors = build.descriptors
    run.notes.extend(build.notes)


def _run_provider_source(
    source: ProviderSourceConfig, settings: ScanSettings, sanitize: Sanitizer, run: _SourceRun
) -> None:
    run.notes.append(PROVIDER_NOT_IMPLEMENTED_NOTE)


def _run_source(source, settings: ScanSettings, sanitize: Sanitizer) -> _SourceRun:
    """Run one source. Containment: one broken source never blocks the others."""

    run = _SourceRun(source.source_type, source.source_id)
    started = time.monotonic()
    try:
        if isinstance(source, McpSourceConfig):
            _run_mcp_source(source, settings, sanitize, run)
        elif isinstance(source, CliSourceConfig):
            _run_cli_source(source, settings, sanitize, run)
        elif isinstance(source, NativeSourceConfig):
            _run_native_source(source, settings, sanitize, run)
        elif isinstance(source, ProviderSourceConfig):
            _run_provider_source(source, settings, sanitize, run)
        else:  # pragma: no cover - the config union is closed
            raise DomainError(
                ErrorCode.CONFIG_INVALID, "unrecognised source configuration"
            )
    except DomainError as exc:
        if exc.code in (ErrorCode.CONFIG_INVALID, ErrorCode.INTERNAL_INVARIANT):
            raise
        run.failed = True
        run.descriptors = ()
        run.notes.append(f"{exc.code.value}: {exc.detail}")
        run.availability = Availability(
            availability_status=AvailabilityStatus.UNAVAILABLE,
            reason=AvailabilityReason.PROBE_FAILED,
        )
    except Exception as exc:  # pragma: no cover - defensive containment
        run.failed = True
        run.descriptors = ()
        run.notes.append(f"source failure: {exc.__class__.__name__}")
        run.availability = Availability(
            availability_status=AvailabilityStatus.UNAVAILABLE,
            reason=AvailabilityReason.PROBE_FAILED,
        )
    finally:
        run.duration_seconds = time.monotonic() - started

    if not run.descriptors and run.availability.availability_status in (
        AvailabilityStatus.UNAVAILABLE,
        AvailabilityStatus.UNKNOWN,
    ):
        if run.availability.reason is not AvailabilityReason.NOT_PROBED:
            run.failed = True

    return run


def _bounded_text(text: str, cap: int) -> str:
    data = text.encode("utf-8")
    if len(data) <= cap:
        return text
    return data[:cap].decode("utf-8", errors="ignore")


def _capture_records(
    run: _SourceRun, cap: int
) -> tuple[RunReportCapture, ...]:
    records: list[RunReportCapture] = []
    for capture in run.captures:
        records.append(
            RunReportCapture(
                source_type=run.source_type,
                source_id=run.source_id,
                stream=capture.stream,
                # An excluded capture contributes no text at all: its content was
                # withheld precisely because it could not be proven safe.
                text="" if capture.excluded else _bounded_text(capture.text, cap),
                truncated=capture.truncated,
                complete=capture.complete,
                redacted=capture.redacted,
                pattern_classes=capture.pattern_classes,
                secret_guard=capture.secret_guard,
                guard_reason=(
                    capture.guard_reason.value
                    if capture.guard_reason is not None
                    else None
                ),
                excluded=capture.excluded,
            )
        )
    return tuple(records)


def _boundary_summary(
    registry: CapabilityRegistry, snapshot: RegistrySnapshot
) -> RunReportBoundarySummary:
    reported = Counter(
        (tool.source.source_type.value, tool.source.source_id)
        for tool in registry.all_tools()
    )
    retained = {
        (record.source_type.value, record.source_id): record.tool_count
        for record in snapshot.sources
    }
    affected = tuple(
        RunReportBoundarySource(
            source_type=key[0],
            source_id=key[1],
            before_count=reported[key],
            after_count=retained.get(key, 0),
        )
        for key in sorted(reported)
        if retained.get(key, 0) < reported[key]
    )
    return RunReportBoundarySummary(
        reported_total_tools=sum(reported.values()),
        retained_total_tools=snapshot.tool_count,
        affected_sources=affected,
    )


def _tool_records(snapshot: RegistrySnapshot) -> tuple[RunReportTool, ...]:
    records: list[RunReportTool] = []
    for tool in snapshot.tools:
        input_block = tool.input_schema
        output_block = tool.output_schema
        records.append(
            RunReportTool(
                tool_id=tool.tool_id,
                canonical_name=tool.canonical_name,
                source_type=tool.source.source_type.value,
                source_id=tool.source.source_id,
                input_normalization_status=(
                    input_block.normalization_status.value
                    if input_block is not None
                    else None
                ),
                output_normalization_status=(
                    output_block.normalization_status.value
                    if output_block is not None
                    else None
                ),
            )
        )
    return tuple(records)


def _build_run_report(
    config: ToolBridgeConfig,
    runs: Sequence[_SourceRun],
    registry: CapabilityRegistry,
    snapshot: RegistrySnapshot,
    *,
    run_id: str,
    observed_at: str,
    duration_seconds: float,
) -> RunReport:
    issue_codes_by_source: dict[tuple[str, str], set[str]] = {}
    for issue in snapshot.issues:
        key = (issue.source_type.value, issue.source_id)
        issue_codes_by_source.setdefault(key, set()).add(issue.code.value)

    sources: list[RunReportSource] = []
    captures: list[RunReportCapture] = []
    errors: list[str] = []

    for run in runs:
        key = run.key
        sources.append(
            RunReportSource(
                source_type=run.source_type,
                source_id=run.source_id,
                config_label=run.config_label,
                resolved_command_path=run.resolved_command_path,
                declarations_path=run.declarations_path,
                probe_id=(
                    run.probe_evidence.probe_result.probe_id
                    if run.probe_evidence is not None
                    else None
                ),
                availability_status=run.availability.availability_status,
                reason=run.availability.reason,
                duration_seconds=run.duration_seconds,
                issue_codes=tuple(sorted(issue_codes_by_source.get(key, set()))),
                tool_count=0,
                unmapped_count=0,
                secret_guard=bool(run.secret_guard_reasons),
                secret_guard_reasons=run.secret_guard_reasons,
                notes=tuple(run.notes),
            )
        )
        captures.extend(_capture_records(run, config.privacy.runreport_raw_bytes))
        errors.extend(run.notes)

    # Final counts come from the snapshot projection, never from the raw runs.
    final_by_source = {
        (record.source_type.value, record.source_id): record
        for record in snapshot.sources
    }
    sources = [
        entry.model_copy(
            update={
                "tool_count": final_by_source[(entry.source_type, entry.source_id)].tool_count,
                "unmapped_count": final_by_source[
                    (entry.source_type, entry.source_id)
                ].unmapped_count,
            }
        )
        for entry in sources
    ]
    sources.sort(key=lambda entry: (entry.source_type, entry.source_id))

    return RunReport(
        run=RunReportRun(
            run_id=run_id,
            observed_at=observed_at,
            duration_seconds=duration_seconds,
            config_path=config.config_path,
        ),
        counts=RunReportCounts(
            configured_sources=len(config.sources),
            final_sources=snapshot.source_count,
            reported_tools=len(registry.all_tools()),
            retained_tools=snapshot.tool_count,
        ),
        boundary_summary=_boundary_summary(registry, snapshot),
        sources=tuple(sources),
        tools=_tool_records(snapshot),
        captures=tuple(captures),
        errors=tuple(errors),
    )


def scan(config: ToolBridgeConfig) -> ScanOutcome:
    """Run one scan: config -> evidence -> registry -> snapshot candidate.

    Parallel-first: independent sources run in a bounded thread pool, and the
    results are deterministically reordered before any semantic assembly, so
    completion order can never reach the snapshot bytes.
    """

    if not isinstance(config, ToolBridgeConfig):
        raise DomainError(ErrorCode.CONFIG_INVALID, "scan requires a ToolBridgeConfig")

    started = time.monotonic()
    run_id = uuid.uuid4().hex
    observed_at = datetime.now(timezone.utc).isoformat()

    sanitize = _sanitizer()
    ordered = config.ordered_sources()

    runs: list[_SourceRun] = []
    if ordered:
        workers = max(1, min(config.scan.max_probes_in_flight, len(ordered)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            runs = list(pool.map(lambda item: _run_source(item, config.scan, sanitize), ordered))

    # Deterministic reorder: concurrency never decides semantics.
    runs.sort(key=lambda run: run.key)

    descriptors = tuple(
        descriptor for run in runs for descriptor in run.descriptors
    )
    failed_sources = tuple(run.key for run in runs if run.failed)
    skipped_sources = tuple(
        run.key for run in runs if run.source_type == SourceType.PROVIDER.value
    )

    registry = CapabilityRegistry(
        descriptors,
        failed_sources=failed_sources,
        skipped_sources=skipped_sources,
    )

    context = SnapshotBuildContext(
        sources=tuple(
            SnapshotSourceEvidence(
                source_type=run.source_type,
                source_id=run.source_id,
                config_label=run.config_label,
                declared_command_basename=run.declared_command_basename,
            )
            for run in runs
        ),
        probes=tuple(
            run.probe_evidence for run in runs if run.probe_evidence is not None
        ),
        orchestration_issues=(),
        secret_guard_reasons=tuple(
            sorted({reason for run in runs for reason in run.secret_guard_reasons})
        ),
    )

    snapshot = build_snapshot(registry, context=context)

    report = _build_run_report(
        config,
        runs,
        registry,
        snapshot,
        run_id=run_id,
        observed_at=observed_at,
        duration_seconds=time.monotonic() - started,
    )

    return ScanOutcome(snapshot=snapshot, run_report=report, registry=registry)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="toolbridge",
        description=(
            "ToolBridge capability evidence plane. Produces deterministic evidence "
            "about tools; it never executes a task, decides a permission, or "
            "declares DONE."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser(
        "scan",
        help="scan configured sources and write snapshot.json plus runreport.json",
    )
    scan_parser.add_argument("--config", required=True, help="path to the TOML config")
    scan_parser.add_argument("--out", required=True, help="path to write snapshot.json")
    scan_parser.add_argument(
        "--report", required=True, help="path to write runreport.json (local only)"
    )
    return parser


def _report_error(exc: BaseException) -> None:
    sys.stderr.write(f"toolbridge: {exc}\n")


def main(argv: Sequence[str] | None = None) -> int:
    """The v0.1 CLI entry point. Returns the frozen exit code."""

    args = _build_parser().parse_args(argv)

    try:
        config = load_config(Path(args.config))
    except DomainError as exc:
        if exc.code in (ErrorCode.CONFIG_INVALID, ErrorCode.PERMISSION_DENIED):
            _report_error(exc)
            return EXIT_CONFIG_INVALID
        raise

    try:
        outcome = scan(config)
    except DomainError as exc:
        if exc.code in (ErrorCode.CONFIG_INVALID, ErrorCode.PERMISSION_DENIED):
            _report_error(exc)
            return EXIT_CONFIG_INVALID
        if exc.code is ErrorCode.INTERNAL_INVARIANT:
            _report_error(exc)
            return EXIT_INTERNAL_INVARIANT
        raise

    # The RunReport is local diagnostics: it is written whenever one exists,
    # including when the snapshot is later refused.
    write_run_report(outcome.run_report, Path(args.report))

    try:
        export_snapshot(outcome.snapshot, Path(args.out))
    except SnapshotExportRejected as exc:
        _report_error(exc)
        return EXIT_EXPORT_REJECTED
    except DomainError as exc:
        if exc.code is ErrorCode.INTERNAL_INVARIANT:
            _report_error(exc)
            return EXIT_INTERNAL_INVARIANT
        raise

    return EXIT_OK


__all__ = [
    "EXIT_CONFIG_INVALID",
    "EXIT_EXPORT_REJECTED",
    "EXIT_INTERNAL_INVARIANT",
    "EXIT_OK",
    "PROVIDER_NOT_IMPLEMENTED_NOTE",
    "ScanOutcome",
    "main",
    "scan",
]
