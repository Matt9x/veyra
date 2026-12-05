"""Deterministic capability registry and indexing (TB-M3).

M3 is a registry / indexing milestone. It does **not** discover tools, probe
tools, execute tools, or choose tools.

Boundaries honoured here:

* Identity is exactly ``ToolDescriptor.tool_id`` (M1-owned). No registry UUID,
  database id, hash id, machine-path id, or runtime handle is introduced.
* Capability membership comes only from explicit ``CapabilityBinding`` records.
  Nothing is inferred from ``tool_id``, ``canonical_name``, ``description``,
  ``schema``, or executable name.
* Unknown capability names are never indexed; they stay visible as UNMAPPED
  evidence.
* No ranking, scoring, best-tool selection, or recommendation surface exists —
  and none may be added. ``tools_by_capability()`` order is deterministic
  serialization order (``tool_id`` lexicographic), never preference order.
* M2 ``SchemaBlock`` and M1 ``Availability`` evidence are stored verbatim and
  never reinterpreted, repaired, or probed.
* Pure in-memory: no subprocess, network, database, environment access, MCP, or
  jsonschema dependency.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from enum import Enum
from types import MappingProxyType

from pydantic import Field, field_validator

from toolbridge.domain.errors import DomainError, ErrorCode
from toolbridge.domain.models import (
    BindingOrigin,
    FrozenDomainModel,
    SourceType,
    ToolDescriptor,
)
from toolbridge.domain.toolid import canonical_source_type

from .vocabulary import is_known_capability

_EMPTY_TOOLS: tuple[ToolDescriptor, ...] = ()


class SourceStatus(str, Enum):
    """Frozen source-level state vocabulary (ARCHITECTURE §5).

    Deliberately distinct from ``AvailabilityStatus``: this describes the
    registry's own processing of a source, never whether a real external tool
    exists. M3 does not probe.
    """

    OK = "OK"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"
    SKIPPED = "SKIPPED"


class IssueScope(str, Enum):
    """Whether recorded error evidence is source-level or tool-level."""

    SOURCE = "SOURCE"
    TOOL = "TOOL"


class SourceKey(FrozenDomainModel):
    """A stable source identity: ``(source_type, source_id)``."""

    source_type: SourceType
    source_id: str = Field(min_length=1)

    @field_validator("source_type", mode="before")
    @classmethod
    def _canonicalize_source_type(cls, value: object) -> str:
        return canonical_source_type(value)

    @property
    def order_key(self) -> tuple[str, str]:
        return (self.source_type.value, self.source_id)


class RegistryIssue(FrozenDomainModel):
    """Structured registry error evidence.

    Error codes travel in these records, never as bare exceptions swallowed by
    the registry, and never as exceptions across the registry boundary.
    """

    code: ErrorCode
    scope: IssueScope
    source_type: SourceType
    source_id: str = Field(min_length=1)
    tool_id: str | None = None

    @field_validator("source_type", mode="before")
    @classmethod
    def _canonicalize_source_type(cls, value: object) -> str:
        return canonical_source_type(value)

    @property
    def order_key(self) -> tuple[str, ...]:
        return (
            self.scope.value,
            self.source_type.value,
            self.source_id,
            self.tool_id or "",
            self.code.value,
        )


class UnmappedCapability(FrozenDomainModel):
    """Evidence that a source declared a capability outside the frozen vocabulary.

    These names are NEVER indexed and never added to the vocabulary. They remain
    visible here so the gap is explicit rather than silently discarded.
    """

    source_type: SourceType
    source_id: str = Field(min_length=1)
    tool_id: str | None = None
    capability: str = Field(min_length=1)
    binding_origin: BindingOrigin | None = None
    evidence: str = ""

    @field_validator("source_type", mode="before")
    @classmethod
    def _canonicalize_source_type(cls, value: object) -> str:
        return canonical_source_type(value)

    @property
    def order_key(self) -> tuple[str, ...]:
        return (
            self.source_type.value,
            self.source_id,
            self.tool_id or "",
            self.capability,
            self.binding_origin.value if self.binding_origin is not None else "",
            self.evidence,
        )


class SourceStatusRecord(FrozenDomainModel):
    """Deterministic per-source registry state."""

    source_type: SourceType
    source_id: str = Field(min_length=1)
    status: SourceStatus
    tool_count: int = Field(ge=0)
    issue_count: int = Field(ge=0)
    unmapped_count: int = Field(ge=0)

    @field_validator("source_type", mode="before")
    @classmethod
    def _canonicalize_source_type(cls, value: object) -> str:
        return canonical_source_type(value)

    @property
    def order_key(self) -> tuple[str, str]:
        return (self.source_type.value, self.source_id)


def _source_keys(values: Iterable[object], label: str) -> dict[tuple[str, str], SourceKey]:
    """Normalize ``SourceKey`` / ``(source_type, source_id)`` declarations."""

    keys: dict[tuple[str, str], SourceKey] = {}
    for value in values:
        if isinstance(value, SourceKey):
            key = value
        elif isinstance(value, tuple) and len(value) == 2:
            key = SourceKey(source_type=value[0], source_id=value[1])
        else:
            raise DomainError(
                ErrorCode.CONFIG_INVALID,
                f"{label} entries must be SourceKey or (source_type, source_id)",
            )
        keys.setdefault(key.order_key, key)
    return keys


def _index_tools(
    descriptors: Iterable[ToolDescriptor],
) -> tuple[
    tuple[ToolDescriptor, ...],
    tuple[RegistryIssue, ...],
    Mapping[str, tuple[ToolDescriptor, ...]],
    Mapping[str, tuple[str, ...]],
    tuple[UnmappedCapability, ...],
]:
    candidates = list(descriptors)
    for candidate in candidates:
        if not isinstance(candidate, ToolDescriptor):
            # Fail-closed, matching the frozen containment model: a caller
            # contract violation is CONFIG_INVALID, not a recorded degradation.
            raise DomainError(
                ErrorCode.CONFIG_INVALID,
                "registry candidates must be ToolDescriptor instances",
            )

    # --- duplicate containment (deterministic, input-order independent) -----
    groups: dict[str, list[ToolDescriptor]] = {}
    for descriptor in candidates:
        groups.setdefault(descriptor.tool_id, []).append(descriptor)

    issues: list[RegistryIssue] = []
    tools: list[ToolDescriptor] = []
    for tool_id in sorted(groups):
        group = groups[tool_id]
        # Canonical-byte tiebreak: identical candidate sets in any enumeration
        # order select the same survivor. Arrival order, insertion order,
        # "most complete", version preference, and confidence play no part.
        survivor = min(group, key=lambda item: item.to_canonical_json())
        tools.append(survivor)
        if len(group) > 1:
            issues.append(
                RegistryIssue(
                    code=ErrorCode.DUPLICATE_ID,
                    scope=IssueScope.TOOL,
                    source_type=survivor.source.source_type,
                    source_id=survivor.source.source_id,
                    tool_id=tool_id,
                )
            )
    tools.sort(key=lambda descriptor: descriptor.tool_id)

    # --- capability indexing (frozen vocabulary only) ----------------------
    # Registered-tool semantics use ONLY the deterministic survivor. Loser
    # capabilities are never merged into the survivor and the registered
    # descriptor is never widened.
    by_capability: dict[str, list[ToolDescriptor]] = {}
    capabilities_by_tool: dict[str, tuple[str, ...]] = {}

    for descriptor in tools:  # already in tool_id order, so lists stay sorted
        known: list[str] = []
        for binding in descriptor.capabilities:
            if is_known_capability(binding.capability):
                known.append(binding.capability)
                by_capability.setdefault(binding.capability, []).append(descriptor)
        capabilities_by_tool[descriptor.tool_id] = tuple(sorted(set(known)))

    # --- UNMAPPED evidence (collected from ALL submitted candidates) -------
    # An unknown capability that appears only on a discarded duplicate must
    # remain visible: unknown names are never silently discarded and never
    # indexed. Evidence is deduplicated by its semantic deterministic key and
    # lexicographically sorted, so resubmitting an identical descriptor does
    # not multiply records and input order never leaks into the result.
    unmapped_by_key: dict[tuple[str, ...], UnmappedCapability] = {}
    for descriptor in candidates:
        for binding in descriptor.capabilities:
            if is_known_capability(binding.capability):
                continue
            observation = UnmappedCapability(
                source_type=descriptor.source.source_type,
                source_id=descriptor.source.source_id,
                tool_id=descriptor.tool_id,
                capability=binding.capability,
                binding_origin=binding.binding_origin,
                evidence=binding.evidence,
            )
            unmapped_by_key.setdefault(observation.order_key, observation)

    unmapped = tuple(
        sorted(unmapped_by_key.values(), key=lambda item: item.order_key)
    )

    return (
        tuple(tools),
        tuple(sorted(issues, key=lambda issue: issue.order_key)),
        MappingProxyType({name: tuple(items) for name, items in by_capability.items()}),
        MappingProxyType(capabilities_by_tool),
        unmapped,
    )


def _source_records(
    tools: tuple[ToolDescriptor, ...],
    issues: tuple[RegistryIssue, ...],
    unmapped: tuple[UnmappedCapability, ...],
    failed: Mapping[tuple[str, str], SourceKey],
    skipped: Mapping[tuple[str, str], SourceKey],
) -> tuple[SourceStatusRecord, ...]:
    tool_counts: dict[tuple[str, str], int] = {}
    for descriptor in tools:
        key = (descriptor.source.source_type.value, descriptor.source.source_id)
        tool_counts[key] = tool_counts.get(key, 0) + 1

    issue_counts: dict[tuple[str, str], int] = {}
    for issue in issues:
        key = (issue.source_type.value, issue.source_id)
        issue_counts[key] = issue_counts.get(key, 0) + 1

    unmapped_counts: dict[tuple[str, str], int] = {}
    for item in unmapped:
        key = (item.source_type.value, item.source_id)
        unmapped_counts[key] = unmapped_counts.get(key, 0) + 1

    records: list[SourceStatusRecord] = []

    for key in sorted(tool_counts):
        degraded = issue_counts.get(key, 0) > 0 or unmapped_counts.get(key, 0) > 0
        records.append(
            SourceStatusRecord(
                source_type=key[0],
                source_id=key[1],
                status=SourceStatus.PARTIAL if degraded else SourceStatus.OK,
                tool_count=tool_counts[key],
                issue_count=issue_counts.get(key, 0),
                unmapped_count=unmapped_counts.get(key, 0),
            )
        )

    for key in failed:
        records.append(
            SourceStatusRecord(
                source_type=key[0],
                source_id=key[1],
                status=SourceStatus.FAILED,
                tool_count=0,
                issue_count=issue_counts.get(key, 0),
                unmapped_count=0,
            )
        )

    for key in skipped:
        records.append(
            SourceStatusRecord(
                source_type=key[0],
                source_id=key[1],
                status=SourceStatus.SKIPPED,
                tool_count=0,
                issue_count=0,
                unmapped_count=0,
            )
        )

    records.sort(key=lambda record: record.order_key)
    return tuple(records)


class CapabilityRegistry:
    """Immutable, deterministic index over a set of ``ToolDescriptor`` records.

    Answers only "which descriptors claim capability X?". It never answers
    "which tool should be used?", "is execution permitted?", "is this tool
    safe?", or "is this evidence true?", and it never declares DONE.
    """

    __slots__ = (
        "_tools",
        "_by_capability",
        "_capabilities_by_tool",
        "_sources",
        "_unmapped",
        "_issues",
    )

    def __init__(
        self,
        descriptors: Iterable[ToolDescriptor] = (),
        *,
        failed_sources: Iterable[object] = (),
        skipped_sources: Iterable[object] = (),
    ) -> None:
        tools, tool_issues, by_capability, capabilities_by_tool, unmapped = (
            _index_tools(descriptors)
        )

        failed = _source_keys(failed_sources, "failed_sources")
        skipped = _source_keys(skipped_sources, "skipped_sources")

        if set(failed) & set(skipped):
            raise DomainError(
                ErrorCode.CONFIG_INVALID,
                "a source cannot be both failed and skipped",
            )
        declared = set(failed) | set(skipped)
        submitted = {
            (descriptor.source.source_type.value, descriptor.source.source_id)
            for descriptor in tools
        }
        if declared & submitted:
            raise DomainError(
                ErrorCode.CONFIG_INVALID,
                "a failed or skipped source must not also submit descriptors",
            )

        # A declared-failed source is recorded as source-level error evidence;
        # a skipped source is an intentional caller decision, not a failure.
        source_issues = tuple(
            RegistryIssue(
                code=ErrorCode.SOURCE_UNAVAILABLE,
                scope=IssueScope.SOURCE,
                source_type=key.source_type,
                source_id=key.source_id,
                tool_id=None,
            )
            for key in failed.values()
        )
        issues = tuple(
            sorted(tool_issues + source_issues, key=lambda issue: issue.order_key)
        )

        sources = _source_records(tools, issues, unmapped, failed, skipped)

        object.__setattr__(self, "_tools", tools)
        object.__setattr__(self, "_by_capability", by_capability)
        object.__setattr__(self, "_capabilities_by_tool", capabilities_by_tool)
        object.__setattr__(self, "_sources", sources)
        object.__setattr__(self, "_unmapped", unmapped)
        object.__setattr__(self, "_issues", issues)

    def __setattr__(self, name: str, value: object) -> None:
        raise TypeError("CapabilityRegistry is immutable")

    def __delattr__(self, name: str) -> None:
        raise TypeError("CapabilityRegistry is immutable")

    # --- deterministic query surface ---------------------------------------

    def all_tools(self) -> tuple[ToolDescriptor, ...]:
        """Every surviving descriptor, sorted by ``tool_id``."""

        return self._tools

    def tools_by_capability(self, capability: str) -> tuple[ToolDescriptor, ...]:
        """Descriptors exposing exactly ``capability``, sorted by ``tool_id``.

        An unknown capability yields a deterministic empty result. No fuzzy
        matching, aliasing, nearest-neighbour lookup, or vocabulary mutation.
        """

        return self._by_capability.get(capability, _EMPTY_TOOLS)

    def capabilities_of(self, tool_id: str) -> tuple[str, ...]:
        """Known capability names bound to ``tool_id``, sorted; empty if absent."""

        return self._capabilities_by_tool.get(tool_id, ())

    def source_status(self) -> tuple[SourceStatusRecord, ...]:
        """Per-source registry state, sorted by ``(source_type, source_id)``."""

        return self._sources

    def unmapped_capabilities(self) -> tuple[UnmappedCapability, ...]:
        """Unknown capability evidence, deterministically ordered; never indexed."""

        return self._unmapped

    def issues(self) -> tuple[RegistryIssue, ...]:
        """Structured registry error evidence, deterministically ordered."""

        return self._issues


__all__ = [
    "CapabilityRegistry",
    "IssueScope",
    "RegistryIssue",
    "SourceKey",
    "SourceStatus",
    "SourceStatusRecord",
    "UnmappedCapability",
]
