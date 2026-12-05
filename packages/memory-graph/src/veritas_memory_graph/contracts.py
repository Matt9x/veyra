"""Frozen contracts for Veritas Memory Graph v0.1.

MEMORY_HAS_NO_TRUTH_AUTHORITY
    This engine stores, relates, ranks and explains claims. It never decides
    which claim is true, never grants permission, never authorizes DONE, never
    overrides a Verifier, and never silently resolves a contradiction.

This module is pure: enums, dataclasses, reason codes, typed errors, the scope
grammar, time normalization, and provenance/metadata validation. No I/O.
"""

from __future__ import annotations

import os
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Optional

__all__ = [
    "MEMORY_HAS_NO_TRUTH_AUTHORITY",
    "Source", "Status", "RelationKind", "EffectiveStatus",
    "ResolutionStatus", "ScopeRelation", "ReasonCode", "ConflictExplanationCode",
    "Provenance", "Reason", "Claim", "Relation", "RelationContext",
    "ConflictSet", "RetrievalResult", "RetrievalBundle", "Explanation",
    "InvariantCheck", "InvariantReport", "LineageView",
    "validate_scope", "scope_segments", "scope_is_ancestor_or_self",
    "scope_relation", "scope_ancestor_depth",
    "canonical_pair", "conflict_id_for",
    "normalize_time", "default_clock", "new_claim_id",
    "validate_provenance", "validate_metadata_keys",
    "MemoryGraphError", "ProvenanceRequiredError", "UnknownClaimError",
    "RelationConflictError", "SupersessionBranchError", "CycleError",
    "ScopeSyntaxError", "SecretKeyRejectedError", "StorageIntegrityError",
    "MemoryGraphClosedError", "InvalidTimeError",
]

MEMORY_HAS_NO_TRUTH_AUTHORITY = (
    "Memory is context, not truth. This engine must never decide which claim "
    "is true, never grant permission, never authorize DONE, never override a "
    "Verifier, and never silently resolve a contradiction."
)

# --------------------------------------------------------------------------
# Errors (typed domain errors; the DB layer is defensive only — see store.py)
# --------------------------------------------------------------------------


class MemoryGraphError(Exception):
    """Base class for all typed domain errors."""


class ProvenanceRequiredError(MemoryGraphError):
    """A claim, relation or lifecycle mutation lacks mandatory provenance."""


class UnknownClaimError(MemoryGraphError):
    """Referenced claim id does not exist."""


class RelationConflictError(MemoryGraphError):
    """Relation or lifecycle request violates a frozen graph constraint."""


class SupersessionBranchError(RelationConflictError):
    """A target already superseded may not gain a second superseder."""


class CycleError(RelationConflictError):
    """DERIVED_FROM / CAUSED_BY edge would create a cycle (forbidden)."""


class ScopeSyntaxError(MemoryGraphError):
    """Scope string violates the frozen formal grammar (no normalization)."""


class SecretKeyRejectedError(MemoryGraphError):
    """metadata key matches the frozen secret-key denylist."""


class StorageIntegrityError(MemoryGraphError):
    """DB-layer defensive constraint fired without a domain-level cause."""


class MemoryGraphClosedError(MemoryGraphError):
    """Operation attempted on a closed MemoryGraph instance."""


class InvalidTimeError(MemoryGraphError):
    """Timestamp is not a strict UTC YYYY-MM-DDTHH:MM:SSZ value, or an
    interval has valid_from >= valid_until."""


# --------------------------------------------------------------------------
# Enums
# --------------------------------------------------------------------------


class Source(str, Enum):
    USER = "user"
    AGENT = "agent"
    TOOL = "tool"
    FILE = "file"
    BENCHMARK = "benchmark"
    IMPORTED = "imported"


class Status(str, Enum):
    """Stored lifecycle subset. EXPIRED / NOT_YET_VALID are derived only."""

    ACTIVE = "ACTIVE"
    SUPERSEDED = "SUPERSEDED"
    RETRACTED = "RETRACTED"


class RelationKind(str, Enum):
    SUPPORTS = "SUPPORTS"
    CONTRADICTS = "CONTRADICTS"
    SUPERSEDES = "SUPERSEDES"
    DERIVED_FROM = "DERIVED_FROM"
    CAUSED_BY = "CAUSED_BY"


class EffectiveStatus(str, Enum):
    """Query-time status: stored lifecycle states plus derived time states."""

    ACTIVE = "ACTIVE"
    SUPERSEDED = "SUPERSEDED"
    RETRACTED = "RETRACTED"
    EXPIRED = "EXPIRED"
    NOT_YET_VALID = "NOT_YET_VALID"


class ResolutionStatus(str, Enum):
    UNRESOLVED = "UNRESOLVED"
    RESOLVED_BY_SUPERSESSION = "RESOLVED_BY_SUPERSESSION"
    RESOLVED_BY_RETRACTION = "RESOLVED_BY_RETRACTION"
    RESOLVED_BY_EXPIRY = "RESOLVED_BY_EXPIRY"


class ScopeRelation(str, Enum):
    SAME = "SAME"
    ANCESTOR = "ANCESTOR"
    DISJOINT = "DISJOINT"


class ReasonCode(str, Enum):
    """Frozen retrieval/explanation reason codes (authoritative, structured)."""

    LEXICAL_MATCH = "LEXICAL_MATCH"
    SCOPE_EXACT = "SCOPE_EXACT"
    SCOPE_ANCESTOR = "SCOPE_ANCESTOR"
    SCOPE_UNFILTERED = "SCOPE_UNFILTERED"
    ACTIVE_AT_QUERY_TIME = "ACTIVE_AT_QUERY_TIME"
    NOT_YET_VALID_UNTIL = "NOT_YET_VALID_UNTIL"
    EXPIRED_AT = "EXPIRED_AT"
    SUPERSEDED_BY = "SUPERSEDED_BY"
    RETRACTED_AT = "RETRACTED_AT"
    CONTRADICTION_ATTACHED = "CONTRADICTION_ATTACHED"
    CONTRADICTION_INACTIVE = "CONTRADICTION_INACTIVE"
    CONFLICT_UNRESOLVED = "CONFLICT_UNRESOLVED"
    SUPPORTED_BY_ATTACHED = "SUPPORTED_BY_ATTACHED"
    CAUSAL_CONTEXT_ATTACHED = "CAUSAL_CONTEXT_ATTACHED"
    DERIVED_FROM_ATTACHED = "DERIVED_FROM_ATTACHED"


class ConflictExplanationCode(str, Enum):
    """Frozen codes used inside ConflictSet.explanation_codes."""

    CONTRADICTION_ASSERTED = "CONTRADICTION_ASSERTED"
    TEMPORAL_OVERLAP = "TEMPORAL_OVERLAP"
    TEMPORAL_OVERLAP_NONE = "TEMPORAL_OVERLAP_NONE"
    SCOPE_SAME = "SCOPE_SAME"
    SCOPE_ANCESTOR = "SCOPE_ANCESTOR"
    SCOPE_DISJOINT = "SCOPE_DISJOINT"
    UNRESOLVED = "UNRESOLVED"
    RESOLVED_BY_SUPERSESSION = "RESOLVED_BY_SUPERSESSION"
    RESOLVED_BY_RETRACTION = "RESOLVED_BY_RETRACTION"
    RESOLVED_BY_EXPIRY = "RESOLVED_BY_EXPIRY"


# --------------------------------------------------------------------------
# Time
# --------------------------------------------------------------------------

_TIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def normalize_time(value: str) -> str:
    """Validate/normalize a strict UTC timestamp. Raises InvalidTimeError."""
    if not isinstance(value, str) or not _TIME_RE.match(value):
        raise InvalidTimeError(
            f"timestamp must be UTC 'YYYY-MM-DDTHH:MM:SSZ', got {value!r}"
        )
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise InvalidTimeError(f"invalid calendar timestamp {value!r}") from exc
    return value


def default_clock() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


Clock = Callable[[], str]

# --------------------------------------------------------------------------
# Scope grammar (frozen formal grammar — no silent normalization)
# --------------------------------------------------------------------------

_IDENT_RE = re.compile(r"^[a-z0-9](?:[a-z0-9_-]{0,62}[a-z0-9])?$")
_TYPED_RE = re.compile(r"^(project|task):(.+)$")
MAX_SEGMENTS = 8


def scope_segments(scope: str) -> tuple[str, ...]:
    validate_scope(scope)
    if scope == "global":
        return ()
    return tuple(scope.split("."))


def validate_scope(scope: str) -> str:
    """Validate against the frozen grammar. Raises ScopeSyntaxError."""
    if not isinstance(scope, str) or not scope:
        raise ScopeSyntaxError("scope must be a non-empty string")
    if scope == "global":
        return scope
    if scope.startswith(".") or scope.endswith(".") or ".." in scope:
        raise ScopeSyntaxError(f"malformed scope path {scope!r}")
    segments = scope.split(".")
    if len(segments) > MAX_SEGMENTS:
        raise ScopeSyntaxError(
            f"scope exceeds {MAX_SEGMENTS} segments: {scope!r}"
        )
    for seg in segments:
        typed = _TYPED_RE.match(seg)
        if typed:
            type_kw, ident = typed.group(1), typed.group(2)
            if ident == "global":
                raise ScopeSyntaxError(
                    f"'global' may not be used as an identifier: {scope!r}"
                )
            if not _IDENT_RE.match(ident):
                raise ScopeSyntaxError(
                    f"invalid identifier {ident!r} in scope {scope!r}"
                )
        else:
            if not _IDENT_RE.match(seg):
                raise ScopeSyntaxError(
                    f"invalid segment {seg!r} in scope {scope!r}"
                )
            if seg == "global":
                raise ScopeSyntaxError(
                    f"'global' is reserved and valid only alone: {scope!r}"
                )
    return scope


def scope_is_ancestor_or_self(claim_scope: str, query_scope: Optional[str]) -> bool:
    """Visibility rule: claim visible at query scope iff claim scope == query
    scope or claim scope is a proper dot-segment ancestor of it. `global` is
    the ancestor of everything. query_scope None = unfiltered."""
    if query_scope is None:
        return True
    if claim_scope == "global":
        return True
    if claim_scope == query_scope:
        return True
    return query_scope.startswith(claim_scope + ".")


def scope_ancestor_depth(claim_scope: str, query_scope: Optional[str]) -> int:
    """scope_rank component: 0 for exact match; otherwise the number of
    query-scope segments above the claim scope (`global` depth = number of
    query-scope segments)."""
    if query_scope is None:
        return 0
    if claim_scope == query_scope:
        return 0
    if claim_scope == "global":
        return len(query_scope.split("."))
    return len(query_scope.split(".")) - len(claim_scope.split("."))


def scope_relation(a: str, b: str) -> ScopeRelation:
    if a == b:
        return ScopeRelation.SAME
    if b.startswith(a + ".") or a.startswith(b + "."):
        return ScopeRelation.ANCESTOR
    return ScopeRelation.DISJOINT


# --------------------------------------------------------------------------
# Identity / provenance / metadata validation
# --------------------------------------------------------------------------

_ULID_CHARS = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_last_ulid: tuple[int, int] = (0, 0)


def new_claim_id() -> str:
    """Time-ordered ULID (26 chars, Crockford base32) with 'mc_' prefix.
    Monotonic within a process; benchmarks pass explicit ids anyway."""
    global _last_ulid
    ms = int(time.time() * 1000) & ((1 << 48) - 1)
    rnd = int.from_bytes(os.urandom(10), "big")
    if (ms, rnd) <= _last_ulid:
        ms, rnd = _last_ulid[0], (_last_ulid[1] + 1) & ((1 << 80) - 1)
        if ms < _last_ulid[0]:
            ms = _last_ulid[0]
    _last_ulid = (ms, rnd)
    value = (ms << 80) | rnd
    chars = []
    for shift in range(125, -5, -5):
        chars.append(_ULID_CHARS[(value >> shift) & 0x1F])
    return "mc_" + "".join(chars)


_SECRET_KEY_RE = re.compile(
    r"secret|token|password|passwd|api[_-]?key|credential|private[_-]?key|"
    r"access[_-]?key",
    re.IGNORECASE,
)


def validate_metadata_keys(metadata: dict) -> dict:
    for key in metadata or {}:
        if _SECRET_KEY_RE.search(str(key)):
            raise SecretKeyRejectedError(
                f"metadata key {key!r} matches the secret-key denylist"
            )
    return dict(metadata or {})


def validate_provenance(
    provenance: Optional["Provenance | dict"],
) -> "Provenance":
    """Domain-layer provenance gate (primary layer; store has its own
    defensive constraints). Raises ProvenanceRequiredError."""
    if provenance is None:
        raise ProvenanceRequiredError("provenance is required")
    if isinstance(provenance, Provenance):
        prov = provenance
    elif isinstance(provenance, dict):
        try:
            prov = Provenance(
                source=provenance["source"], source_ref=provenance["source_ref"],
                note=provenance.get("note"),
            )
        except KeyError as exc:
            raise ProvenanceRequiredError(
                f"provenance dict missing field {exc.args[0]!r}"
            ) from exc
    else:
        raise ProvenanceRequiredError(
            f"provenance must be Provenance or dict, got {type(provenance).__name__}"
        )
    if not isinstance(prov.source, Source):
        if isinstance(prov.source, str):
            try:
                prov = Provenance(
                    source=Source(prov.source), source_ref=prov.source_ref,
                    note=prov.note,
                )
            except ValueError:
                raise ProvenanceRequiredError(
                    f"unknown provenance source {prov.source!r}"
                ) from None
        else:
            raise ProvenanceRequiredError(
                f"provenance source must be a Source enum, got {prov.source!r}"
            )
    if not isinstance(prov.source_ref, str) or not prov.source_ref.strip():
        raise ProvenanceRequiredError("provenance source_ref must be non-empty")
    return prov


# --------------------------------------------------------------------------
# Dataclasses
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Reason:
    code: str
    params: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"code": self.code, "params": dict(sorted(self.params.items()))}


@dataclass(frozen=True)
class Provenance:
    source: Source
    source_ref: str
    note: Optional[str] = None

    def to_dict(self) -> dict:
        out = {"source": self.source.value, "source_ref": self.source_ref}
        if self.note is not None:
            out["note"] = self.note
        return out


@dataclass(frozen=True)
class Claim:
    id: str
    content: str
    scope: str
    source: Source
    source_ref: str
    confidence: float
    status: Status
    created_at: str
    observed_at: str
    last_confirmed_at: Optional[str] = None
    valid_from: Optional[str] = None
    valid_until: Optional[str] = None
    superseded_by: Optional[str] = None
    superseded_at: Optional[str] = None
    retracted_at: Optional[str] = None
    metadata: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "content": self.content,
            "scope": self.scope,
            "source": self.source.value,
            "source_ref": self.source_ref,
            "confidence": self.confidence,
            "status": self.status.value,
            "created_at": self.created_at,
            "observed_at": self.observed_at,
            "last_confirmed_at": self.last_confirmed_at,
            "valid_from": self.valid_from,
            "valid_until": self.valid_until,
            "superseded_by": self.superseded_by,
            "superseded_at": self.superseded_at,
            "retracted_at": self.retracted_at,
            "metadata": self.metadata,
        }


@dataclass(frozen=True)
class Relation:
    kind: RelationKind
    src_id: str
    dst_id: str
    confidence: Optional[float]
    provenance: Provenance
    created_at: str
    rowid: Optional[int] = None

    def to_dict(self) -> dict:
        return {
            "kind": self.kind.value,
            "src_id": self.src_id,
            "dst_id": self.dst_id,
            "confidence": self.confidence,
            "provenance": self.provenance.to_dict(),
            "created_at": self.created_at,
        }


@dataclass(frozen=True)
class RelationContext:
    """A 1-hop related claim attached to a retrieval result."""

    kind: RelationKind
    direction: str  # "OUT" (result -> related) or "IN" (related -> result)
    claim: Claim

    def to_dict(self) -> dict:
        return {
            "kind": self.kind.value,
            "direction": self.direction,
            "claim": self.claim.to_dict(),
        }


@dataclass(frozen=True)
class ConflictSet:
    """One CONTRADICTS edge = one ConflictSet. Never merged into components."""

    conflict_id: str
    claims: tuple  # tuple[Claim, Claim], canonical order (by claim id)
    evidence: Relation
    scope_relation: ScopeRelation
    temporal_overlap: bool
    resolution_status: ResolutionStatus
    explanation_codes: tuple  # tuple[ConflictExplanationCode, ...]

    def to_dict(self) -> dict:
        return {
            "conflict_id": self.conflict_id,
            "claims": [c.to_dict() for c in self.claims],
            "evidence": self.evidence.to_dict(),
            "scope_relation": self.scope_relation.value,
            "temporal_overlap": self.temporal_overlap,
            "resolution_status": self.resolution_status.value,
            "explanation_codes": [c.value for c in self.explanation_codes],
        }


@dataclass(frozen=True)
class RetrievalResult:
    claim: Claim
    fts_rank: Optional[float]  # raw bm25, LOWER = BETTER; None for attached
    scope_match: str  # "EXACT" | "ANCESTOR:<scope>" | "UNFILTERED"
    temporal_status: EffectiveStatus
    relation_context: tuple  # tuple[RelationContext, ...]
    conflicts: tuple  # tuple[str, ...] conflict_ids
    reason_codes: tuple  # tuple[Reason, ...]
    attached_via: Optional[str] = None  # None=primary; e.g. CONTRADICTION_ATTACHED

    def to_dict(self) -> dict:
        return {
            "claim": self.claim.to_dict(),
            "fts_rank": self.fts_rank,
            "scope_match": self.scope_match,
            "temporal_status": self.temporal_status.value,
            "relation_context": [rc.to_dict() for rc in self.relation_context],
            "conflicts": list(self.conflicts),
            "reason_codes": [rc.to_dict() for rc in self.reason_codes],
            "attached_via": self.attached_via,
        }


@dataclass(frozen=True)
class RetrievalBundle:
    query: str
    scope: Optional[str]
    at_time: str
    limit: int
    results: tuple  # tuple[RetrievalResult, ...]
    conflict_sets: tuple  # tuple[ConflictSet, ...]

    def to_dict(self) -> dict:
        return {
            "query": self.query,
            "scope": self.scope,
            "at_time": self.at_time,
            "limit": self.limit,
            "results": [r.to_dict() for r in self.results],
            "conflict_sets": [cs.to_dict() for cs in self.conflict_sets],
        }


@dataclass(frozen=True)
class Explanation:
    target: str  # "retrieval_result" | "conflict_set" | "claim"
    structured: tuple  # tuple[Reason, ...] — AUTHORITATIVE
    prose: str  # derived convenience output — NEVER machine truth
    authoritative: bool = False

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "structured": [r.to_dict() for r in self.structured],
            "prose": self.prose,
            "authoritative": self.authoritative,
        }


@dataclass(frozen=True)
class InvariantCheck:
    name: str
    ok: bool
    detail: str


@dataclass(frozen=True)
class InvariantReport:
    ok: bool
    checks: tuple  # tuple[InvariantCheck, ...]

    def to_dict(self) -> dict:
        return {
            "ok": self.ok,
            "checks": [
                {"name": c.name, "ok": c.ok, "detail": c.detail}
                for c in self.checks
            ],
        }


@dataclass(frozen=True)
class LineageView:
    """Current-state + supersession-lineage view. NO event history exists."""

    claim: Claim
    predecessors: tuple  # older claims this one supersedes (transitive)
    successors: tuple  # newer claims superseding this one (transitive)

    def to_dict(self) -> dict:
        return {
            "claim": self.claim.to_dict(),
            "predecessors": [c.to_dict() for c in self.predecessors],
            "successors": [c.to_dict() for c in self.successors],
        }


# --------------------------------------------------------------------------
# Graph helpers shared by relations / conflicts modules
# --------------------------------------------------------------------------


def canonical_pair(a: str, b: str) -> tuple:
    """Canonical (smaller, larger) ordering for symmetric CONTRADICTS storage."""
    return (a, b) if a <= b else (b, a)


def conflict_id_for(id_a: str, id_b: str) -> str:
    lo, hi = canonical_pair(id_a, id_b)
    return f"cs:{lo}:{hi}"


def effective_status(claim: Claim, at_time: str) -> EffectiveStatus:
    """Frozen evaluation order: lifecycle beats interval (MEMORY-SEMANTICS §2)."""
    if claim.status == Status.RETRACTED:
        return EffectiveStatus.RETRACTED
    if claim.status == Status.SUPERSEDED:
        return EffectiveStatus.SUPERSEDED
    if claim.valid_from is not None and at_time < claim.valid_from:
        return EffectiveStatus.NOT_YET_VALID
    if claim.valid_until is not None and at_time >= claim.valid_until:
        return EffectiveStatus.EXPIRED
    return EffectiveStatus.ACTIVE


def intervals_overlap(a: "Claim", b: "Claim") -> bool:
    """Pure interval intersection of validity intervals (None = unbounded)."""
    start = max(a.valid_from or "", b.valid_from or "")
    end_candidates = [v for v in (a.valid_until, b.valid_until) if v is not None]
    end = min(end_candidates) if end_candidates else None
    if end is None:
        return True
    return start < end
