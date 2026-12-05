"""Deterministic ``RegistrySnapshot`` construction (TB-M5-002).

Frozen contract: ``SNAPSHOT_SPEC.md`` §4/§5/§6, ``DOMAIN_MODEL.md`` §8,
``DECISIONS.md`` D07/D08/D10/D13/D17/D18 and the M5 implementation clarification.

The builder is a **pure projection**. It never probes, never reads the
environment, never discovers sources, never mutates the registry, and never
writes files. Its only inputs are an already-built ``CapabilityRegistry`` and an
explicit :class:`SnapshotBuildContext` carrying the evidence the registry does
not own (source labels, probe outcomes, orchestration issues, guard reasons).

Everything is ordered before it is serialized, so enumeration order and
concurrency completion order cannot reach the snapshot bytes.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
from itertools import chain
from typing import Any

from pydantic import Field, field_validator

from toolbridge.domain.errors import DomainError, ErrorCode
from toolbridge.domain.models import (
    AvailabilityReason,
    AvailabilityStatus,
    FrozenDomainModel,
    ProbeResult,
    SourceType,
    ToolDescriptor,
)
from toolbridge.domain.toolid import canonical_source_type
from toolbridge.registry import (
    CapabilityRegistry,
    IssueScope,
    RegistryIssue,
    SourceStatus,
    SourceStatusRecord,
    UnmappedCapability,
)
from toolbridge.version import (
    DESCRIPTOR_SCHEMA_VERSION,
    NORMALIZATION_VERSION,
    PACKAGE_VERSION,
    SNAPSHOT_SCHEMA_VERSION,
)

from .canonical import (
    SNAPSHOT_DIGEST_FIELD,
    compute_snapshot_digest,
    semantic_payload,
)

#: D18: max tools retained per source.
PER_SOURCE_TOOL_LIMIT = 1024

#: D18: max tools retained across one snapshot.
TOTAL_TOOL_LIMIT = 4096

#: The frozen unresolved SECRET_GUARD vocabulary (mirrors M4 ``SecretGuardReason``).
#: Exactly the two states SECURITY §2 names — content that could not be safely
#: redacted, or whose tail was never scanned. Capture *incompleteness* is not
#: here: it is diagnostic completeness evidence (``SanitizedCapture.complete``),
#: it is not a security fact, and it never blocks an export.
#: Kept as plain strings on purpose: ``snapshot/`` must not import
#: ``toolbridge.probes`` (ARCHITECTURE §1 dependency direction).
SECRET_GUARD_REASONS: tuple[str, ...] = ("BINARY", "OVERSIZED")

_SourceKey = tuple[str, str]


def _source_key(source_type: object, source_id: str) -> _SourceKey:
    return (canonical_source_type(source_type), source_id)


def _validate_basename(value: str | None) -> str | None:
    if value is None:
        return None
    if value == "" or "/" in value or "\\" in value:
        raise ValueError("declared_command_basename must be a non-empty basename")
    return value


class SnapshotSourceEvidence(FrozenDomainModel):
    """Source-level metadata the registry does not carry.

    ``config_label`` and ``declared_command_basename`` are already sanitized by
    the composition root before they reach this model. The basename is
    deliberately the only executable-path-shaped value that may reach the
    snapshot (SECURITY §3, closure A3).
    """

    source_type: SourceType
    source_id: str = Field(min_length=1)
    config_label: str | None = None
    declared_command_basename: str | None = None

    @field_validator("source_type", mode="before")
    @classmethod
    def _canonicalize_source_type(cls, value: object) -> str:
        return canonical_source_type(value)

    @field_validator("declared_command_basename")
    @classmethod
    def _check_basename(cls, value: str | None) -> str | None:
        return _validate_basename(value)

    @property
    def order_key(self) -> _SourceKey:
        return (self.source_type.value, self.source_id)


class SnapshotProbeEvidence(FrozenDomainModel):
    """One executed probe's snapshot-safe evidence, attributed to its source.

    ``ProbeResult`` (M1) is reused verbatim and is never reshaped.
    """

    source_type: SourceType
    source_id: str = Field(min_length=1)
    probe_result: ProbeResult

    @field_validator("source_type", mode="before")
    @classmethod
    def _canonicalize_source_type(cls, value: object) -> str:
        return canonical_source_type(value)

    @property
    def order_key(self) -> tuple[str, str, str]:
        return (self.source_type.value, self.source_id, self.probe_result.probe_id)


class SnapshotBuildContext(FrozenDomainModel):
    """Explicit, M5-local evidence carrier for :func:`build_snapshot`.

    Not a second registry, not a planner, not a selector, and never authority
    state. It exists because a ``CapabilityRegistry`` legitimately knows nothing
    about source labels, probe outcomes, orchestration issues, or guard reasons.
    """

    sources: tuple[SnapshotSourceEvidence, ...] = ()
    probes: tuple[SnapshotProbeEvidence, ...] = ()
    orchestration_issues: tuple[RegistryIssue, ...] = ()
    secret_guard_reasons: tuple[str, ...] = ()

    @field_validator("secret_guard_reasons", mode="before")
    @classmethod
    def _canonical_guard_reasons(cls, value: object) -> tuple[str, ...]:
        if value is None:
            return ()
        if isinstance(value, str):
            raise TypeError("secret_guard_reasons must be a collection")
        reasons = sorted(set(value))
        unknown = [reason for reason in reasons if reason not in SECRET_GUARD_REASONS]
        if unknown:
            raise ValueError(
                f"unknown SECRET_GUARD reason(s): {unknown}; the frozen vocabulary "
                f"is {list(SECRET_GUARD_REASONS)}"
            )
        return tuple(reasons)


class SnapshotProbeRecord(FrozenDomainModel):
    """The frozen flat ``probes[]`` wire element (SNAPSHOT_SPEC §4.6)."""

    source_type: SourceType
    source_id: str = Field(min_length=1)
    probe_id: str = Field(min_length=1)
    availability_status: AvailabilityStatus = AvailabilityStatus.UNKNOWN
    reason: AvailabilityReason = AvailabilityReason.NOT_PROBED
    exit_code: int | None = None
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    redacted: bool = False

    @field_validator("source_type", mode="before")
    @classmethod
    def _canonicalize_source_type(cls, value: object) -> str:
        return canonical_source_type(value)

    @classmethod
    def from_evidence(cls, evidence: SnapshotProbeEvidence) -> SnapshotProbeRecord:
        """Flatten one ``SnapshotProbeEvidence`` into the wire element."""

        result = evidence.probe_result
        return cls(
            source_type=evidence.source_type,
            source_id=evidence.source_id,
            probe_id=result.probe_id,
            availability_status=result.availability_status,
            reason=result.reason,
            exit_code=result.exit_code,
            stdout_truncated=result.stdout_truncated,
            stderr_truncated=result.stderr_truncated,
            redacted=result.redacted,
        )

    @property
    def order_key(self) -> tuple[str, str, str]:
        return (self.source_type.value, self.source_id, self.probe_id)


class SnapshotSourceRecord(FrozenDomainModel):
    """The final, M5-projected ``sources[]`` wire element.

    These counts are NOT a copy of ``SourceStatusRecord``: M5's D18 bounds and
    merged issues can change ``tool_count``, ``issue_count`` and ``status``.
    """

    source_type: SourceType
    source_id: str = Field(min_length=1)
    status: SourceStatus
    tool_count: int = Field(ge=0)
    issue_count: int = Field(ge=0)
    unmapped_count: int = Field(ge=0)
    config_label: str | None = None
    declared_command_basename: str | None = None

    @field_validator("source_type", mode="before")
    @classmethod
    def _canonicalize_source_type(cls, value: object) -> str:
        return canonical_source_type(value)

    @field_validator("declared_command_basename")
    @classmethod
    def _check_basename(cls, value: str | None) -> str | None:
        return _validate_basename(value)

    @property
    def order_key(self) -> _SourceKey:
        return (self.source_type.value, self.source_id)


class RegistrySnapshot(FrozenDomainModel):
    """The v0.1 product output: semantic, normalized, deterministic evidence.

    Time-free by contract. No wall clock, no run id, no duration, no absolute
    path, no raw payload, no environment value. The digest is computed over the
    payload excluding ``snapshot_digest`` and that field is added last.

    An in-memory candidate MAY carry an unresolved ``secret_guard``; a legally
    exported file may not (see :func:`toolbridge.snapshot.export_snapshot`).
    """

    snapshot_schema_version: str = SNAPSHOT_SCHEMA_VERSION
    descriptor_schema_version: str = DESCRIPTOR_SCHEMA_VERSION
    normalization_version: str = NORMALIZATION_VERSION
    toolbridge_version: str = PACKAGE_VERSION

    source_count: int = Field(ge=0)
    tool_count: int = Field(ge=0)

    secret_guard: bool = False
    secret_guard_reasons: tuple[str, ...] = ()

    sources: tuple[SnapshotSourceRecord, ...] = ()
    tools: tuple[ToolDescriptor, ...] = ()
    probes: tuple[SnapshotProbeRecord, ...] = ()
    unmapped_capabilities: tuple[UnmappedCapability, ...] = ()
    issues: tuple[RegistryIssue, ...] = ()

    snapshot_digest: str = Field(default="", pattern=r"^(?:|sha256:[0-9a-f]{64})$")

    @field_validator("snapshot_schema_version")
    @classmethod
    def _check_snapshot_version(cls, value: str) -> str:
        if value != SNAPSHOT_SCHEMA_VERSION:
            raise ValueError("SNAPSHOT_SCHEMA_VERSION_MISMATCH")
        return value

    @field_validator("descriptor_schema_version")
    @classmethod
    def _check_descriptor_version(cls, value: str) -> str:
        if value != DESCRIPTOR_SCHEMA_VERSION:
            raise ValueError("DESCRIPTOR_SCHEMA_VERSION_MISMATCH")
        return value

    @field_validator("normalization_version")
    @classmethod
    def _check_normalization_version(cls, value: str) -> str:
        if value != NORMALIZATION_VERSION:
            raise ValueError("NORMALIZATION_VERSION_MISMATCH")
        return value

    @field_validator("toolbridge_version")
    @classmethod
    def _check_toolbridge_version(cls, value: str) -> str:
        if value != PACKAGE_VERSION:
            raise ValueError("TOOLBRIDGE_VERSION_MISMATCH")
        return value

    @field_validator("secret_guard_reasons", mode="before")
    @classmethod
    def _canonical_guard_reasons(cls, value: object) -> tuple[str, ...]:
        return SnapshotBuildContext._canonical_guard_reasons(value)

    def to_payload(self) -> dict[str, Any]:
        """The complete top-level object, including ``snapshot_digest``."""

        return self.model_dump(mode="json")

    def semantic_payload(self) -> dict[str, Any]:
        """The digested payload: everything except ``snapshot_digest``."""

        return semantic_payload(self.to_payload())


def _context_source_index(
    context: SnapshotBuildContext,
) -> dict[_SourceKey, SnapshotSourceEvidence]:
    index: dict[_SourceKey, SnapshotSourceEvidence] = {}
    for evidence in context.sources:
        key = evidence.order_key
        if key in index:
            raise DomainError(
                ErrorCode.CONFIG_INVALID,
                f"SnapshotBuildContext declares source {key!r} more than once",
            )
        index[key] = evidence
    return index


def _validate_context(
    registry: CapabilityRegistry,
    context: SnapshotBuildContext,
    registry_records: Mapping[_SourceKey, SourceStatusRecord],
) -> dict[_SourceKey, SnapshotSourceEvidence]:
    """Fail-closed context/registry consistency (R5 invariants 1–6)."""

    index = _context_source_index(context)

    missing = sorted(set(registry_records) - set(index))
    if missing:
        raise DomainError(
            ErrorCode.CONFIG_INVALID,
            f"SnapshotBuildContext is missing evidence for registry source(s) {missing!r}",
        )

    tools_by_source: Counter[_SourceKey] = Counter(
        _source_key(tool.source.source_type, tool.source.source_id)
        for tool in registry.all_tools()
    )
    invented = sorted(
        key for key in set(index) - set(registry_records) if tools_by_source.get(key, 0)
    )
    if invented:
        raise DomainError(
            ErrorCode.CONFIG_INVALID,
            "SnapshotBuildContext invents source(s) with tools unknown to the "
            f"registry: {invented!r}",
        )

    seen_probes: set[tuple[str, str, str]] = set()
    for probe in context.probes:
        key = _source_key(probe.source_type, probe.source_id)
        if key not in index:
            raise DomainError(
                ErrorCode.CONFIG_INVALID,
                f"probe evidence references unknown source {key!r}",
            )
        if probe.order_key in seen_probes:
            raise DomainError(
                ErrorCode.CONFIG_INVALID,
                f"duplicate probe evidence for {probe.order_key!r}",
            )
        seen_probes.add(probe.order_key)

    return index


def _apply_bounds(
    tools: Iterable[ToolDescriptor],
) -> tuple[
    tuple[ToolDescriptor, ...],
    dict[_SourceKey, int],
    dict[_SourceKey, int],
]:
    """Apply D18's per-source then global tool caps deterministically.

    Returns the retained tools plus, per source, how many tools the per-source
    and global bounds removed. Retention order is always ``tool_id`` — never
    enumeration order.
    """

    by_source: dict[_SourceKey, list[ToolDescriptor]] = {}
    for descriptor in tools:
        by_source.setdefault(
            _source_key(descriptor.source.source_type, descriptor.source.source_id), []
        ).append(descriptor)

    per_source_dropped: dict[_SourceKey, int] = {}
    per_source_kept: list[ToolDescriptor] = []
    for key in sorted(by_source):
        group = sorted(by_source[key], key=lambda descriptor: descriptor.tool_id)
        if len(group) > PER_SOURCE_TOOL_LIMIT:
            per_source_dropped[key] = len(group) - PER_SOURCE_TOOL_LIMIT
            group = group[:PER_SOURCE_TOOL_LIMIT]
        per_source_kept.extend(group)

    retained = sorted(per_source_kept, key=lambda descriptor: descriptor.tool_id)
    global_dropped: dict[_SourceKey, int] = {}
    if len(retained) > TOTAL_TOOL_LIMIT:
        for descriptor in retained[TOTAL_TOOL_LIMIT:]:
            key = _source_key(descriptor.source.source_type, descriptor.source.source_id)
            global_dropped[key] = global_dropped.get(key, 0) + 1
        retained = retained[:TOTAL_TOOL_LIMIT]

    return tuple(retained), per_source_dropped, global_dropped


def _bound_issues(
    per_source_dropped: Mapping[_SourceKey, int],
    global_dropped: Mapping[_SourceKey, int],
) -> tuple[RegistryIssue, ...]:
    """One SOURCE-scoped ``BOUND_EXCEEDED`` issue per affected source.

    No ``GLOBAL`` scope is ever invented, and a source affected by both bounds
    yields exactly one issue (the merge dedupes by semantic key).
    """

    affected = sorted(set(per_source_dropped) | set(global_dropped))
    return tuple(
        RegistryIssue(
            code=ErrorCode.BOUND_EXCEEDED,
            scope=IssueScope.SOURCE,
            source_type=key[0],
            source_id=key[1],
            tool_id=None,
        )
        for key in affected
    )


def _merge_issues(*groups: Iterable[RegistryIssue]) -> tuple[RegistryIssue, ...]:
    """Semantic merge: dedupe by the R4 key, then sort by it."""

    merged: dict[tuple[str, ...], RegistryIssue] = {}
    for issue in chain.from_iterable(groups):
        merged.setdefault(issue.order_key, issue)
    return tuple(sorted(merged.values(), key=lambda issue: issue.order_key))


def _project_sources(
    registry_records: Mapping[_SourceKey, SourceStatusRecord],
    context_index: Mapping[_SourceKey, SnapshotSourceEvidence],
    tools: tuple[ToolDescriptor, ...],
    issues: tuple[RegistryIssue, ...],
    unmapped: tuple[UnmappedCapability, ...],
    bound_affected: set[_SourceKey],
) -> tuple[SnapshotSourceRecord, ...]:
    """The final M5 source projection (R8 D). Output-only; mutates nothing."""

    tool_counts: Counter[_SourceKey] = Counter(
        _source_key(tool.source.source_type, tool.source.source_id) for tool in tools
    )
    issue_counts: Counter[_SourceKey] = Counter(
        _source_key(issue.source_type, issue.source_id) for issue in issues
    )
    unmapped_counts: Counter[_SourceKey] = Counter(
        _source_key(item.source_type, item.source_id) for item in unmapped
    )

    records: list[SnapshotSourceRecord] = []
    for key in sorted(set(registry_records) | set(context_index)):
        base = registry_records.get(key)
        base_status = base.status if base is not None else None
        issue_count = issue_counts.get(key, 0)
        unmapped_count = unmapped_counts.get(key, 0)

        if base_status is SourceStatus.FAILED:
            status = SourceStatus.FAILED
        elif base_status is SourceStatus.SKIPPED:
            status = SourceStatus.SKIPPED
        elif (
            base_status is SourceStatus.PARTIAL
            or issue_count > 0
            or unmapped_count > 0
            or key in bound_affected
        ):
            status = SourceStatus.PARTIAL
        else:
            status = SourceStatus.OK

        evidence = context_index[key]
        records.append(
            SnapshotSourceRecord(
                source_type=key[0],
                source_id=key[1],
                status=status,
                tool_count=tool_counts.get(key, 0),
                issue_count=issue_count,
                unmapped_count=unmapped_count,
                config_label=evidence.config_label,
                declared_command_basename=evidence.declared_command_basename,
            )
        )
    return tuple(records)


def build_snapshot(
    registry: CapabilityRegistry,
    *,
    context: SnapshotBuildContext,
) -> RegistrySnapshot:
    """Project a registry plus explicit M5 context into a ``RegistrySnapshot``.

    Pure and deterministic: the same registry and context always produce
    byte-identical snapshot bytes, regardless of enumeration or completion order.
    """

    if not isinstance(registry, CapabilityRegistry):
        raise DomainError(
            ErrorCode.CONFIG_INVALID, "build_snapshot requires a CapabilityRegistry"
        )
    if not isinstance(context, SnapshotBuildContext):
        raise DomainError(
            ErrorCode.CONFIG_INVALID, "build_snapshot requires a SnapshotBuildContext"
        )

    registry_records = {
        record.order_key: record for record in registry.source_status()
    }
    context_index = _validate_context(registry, context, registry_records)

    retained, per_source_dropped, global_dropped = _apply_bounds(registry.all_tools())

    issues = _merge_issues(
        registry.issues(),
        context.orchestration_issues,
        _bound_issues(per_source_dropped, global_dropped),
    )

    unmapped = tuple(
        sorted(registry.unmapped_capabilities(), key=lambda item: item.order_key)
    )

    sources = _project_sources(
        registry_records,
        context_index,
        retained,
        issues,
        unmapped,
        set(per_source_dropped) | set(global_dropped),
    )

    probes = tuple(
        sorted(
            (SnapshotProbeRecord.from_evidence(evidence) for evidence in context.probes),
            key=lambda record: record.order_key,
        )
    )

    reasons = tuple(sorted(set(context.secret_guard_reasons)))

    candidate = RegistrySnapshot(
        source_count=len(sources),
        tool_count=len(retained),
        secret_guard=bool(reasons),
        secret_guard_reasons=reasons,
        sources=sources,
        tools=retained,
        probes=probes,
        unmapped_capabilities=unmapped,
        issues=issues,
    )

    payload = candidate.to_payload()
    digest = compute_snapshot_digest(payload)
    return RegistrySnapshot.model_validate(
        {**semantic_payload(payload), SNAPSHOT_DIGEST_FIELD: digest}
    )


__all__ = [
    "PER_SOURCE_TOOL_LIMIT",
    "SECRET_GUARD_REASONS",
    "TOTAL_TOOL_LIMIT",
    "RegistrySnapshot",
    "SnapshotBuildContext",
    "SnapshotProbeEvidence",
    "SnapshotProbeRecord",
    "SnapshotSourceEvidence",
    "SnapshotSourceRecord",
    "build_snapshot",
]
