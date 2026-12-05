"""Typed contracts for veritas-retrieval-policy v0.1.

Authority: PLAN.md (PLAN_REVISION = "v0.1-closure1.1").
All models are frozen; all enums are closed and versioned.
"""

from __future__ import annotations

import hashlib
import re
from enum import Enum, IntEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

RETRIEVAL_POLICY_VERSION = "v0.1"
CANDIDATE_SCHEMA_VERSION = "v0.1"
METRIC_VERSION = "v0.1"
PLAN_REVISION = "v0.1-closure1.1"

RETRIEVAL_HAS_NO_TRUTH_OR_AUTHORITY = True

FRESHNESS_THRESHOLD = 30
JACCARD_NEAR_DUPLICATE_THRESHOLD = 0.9
MATCH_THRESHOLD = 0.5
LEXICAL_HIGH_COVERAGE = 0.75
COUNTEREVIDENCE_MAX_LEADS = 2
HISTORY_MAX_ENTRIES = 20


def compute_content_hash(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def normalize_content(content: str) -> str:
    return " ".join(content.lower().split())


def tokenize(text: str) -> frozenset[str]:
    return frozenset(re.findall(r"[a-z0-9]+", text.lower()))


_DRIVE_RE = re.compile(r"^[A-Za-z]:")


def canonicalize_repo_path(path: str) -> str:
    """Canonicalize a repository-relative POSIX path or scope prefix.

    Rejects absolute paths, "." / ".." components, backslash ambiguity, and
    empty segments. A trailing "/" marks a directory prefix and is preserved.
    """
    if not isinstance(path, str) or not path:
        raise ValueError("empty path")
    if "\\" in path:
        raise ValueError(f"backslash ambiguity in path: {path!r}")
    if path.startswith("/") or path.startswith("//") or _DRIVE_RE.match(path):
        raise ValueError(f"absolute path rejected: {path!r}")
    segments = path.split("/")
    is_dir = segments[-1] == ""
    body = segments[:-1] if is_dir else segments
    if not body:
        raise ValueError(f"degenerate path: {path!r}")
    for seg in body:
        if seg in ("", ".", ".."):
            raise ValueError(f"invalid path segment {seg!r} in {path!r}")
    return "/".join(segments)


def path_matches_prefix(path: str, prefix: str) -> bool:
    """Boundary-respecting match (R0-A): directory prefixes match descendants,
    exact-file prefixes match only the identical path. Never raw startswith
    on a file prefix."""
    canon_path = canonicalize_repo_path(path)
    canon_prefix = canonicalize_repo_path(prefix)
    if canon_prefix.endswith("/"):
        return canon_path.startswith(canon_prefix)
    return canon_path == canon_prefix


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True)


class Scope(_Frozen):
    project: str | None = None
    path_prefixes: tuple[str, ...] | None = None
    source_types: tuple[str, ...] | None = None
    tags: tuple[str, ...] | None = None

    @model_validator(mode="after")
    def _canonical(self) -> "Scope":
        if self.path_prefixes is not None:
            object.__setattr__(
                self,
                "path_prefixes",
                tuple(sorted(canonicalize_repo_path(p) for p in self.path_prefixes)),
            )
        if self.source_types is not None:
            object.__setattr__(self, "source_types", tuple(sorted(set(self.source_types))))
        if self.tags is not None:
            object.__setattr__(self, "tags", tuple(sorted(set(self.tags))))
        return self


class NeedKind(str, Enum):
    FACT = "FACT"
    IMPLEMENTATION = "IMPLEMENTATION"
    CONFIGURATION = "CONFIGURATION"
    BEHAVIOUR = "BEHAVIOUR"
    COUNTEREVIDENCE = "COUNTEREVIDENCE"


class NeedPriority(IntEnum):
    P0 = 0
    P1 = 1
    P2 = 2
    OPTIONAL = 3


REQUIRED_MAX_RANK = 2


def is_required(priority: NeedPriority) -> bool:
    return int(priority) <= REQUIRED_MAX_RANK


class NeedStatus(str, Enum):
    OPEN = "OPEN"
    COVERED = "COVERED"
    CONTESTED = "CONTESTED"
    BLOCKED = "BLOCKED"


class BlockedReason(str, Enum):
    DEPENDENCY = "DEPENDENCY"
    CONFLICT = "CONFLICT"
    HOST = "HOST"


class AccessClassification(str, Enum):
    PUBLIC = "PUBLIC"
    RESTRICTED = "RESTRICTED"
    REDACTED = "REDACTED"


class ConflictBasis(str, Enum):
    DECLARED = "DECLARED"
    STRUCTURAL = "STRUCTURAL"


class ConflictAvailability(str, Enum):
    AVAILABLE = "AVAILABLE"
    WITHHELD = "WITHHELD"
    UNAVAILABLE = "UNAVAILABLE"


class ScopeRelation(str, Enum):
    EXACT = "EXACT"
    CONTAINED = "CONTAINED"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"


class Novelty(str, Enum):
    NOVEL = "NOVEL"
    REFRESHED = "REFRESHED"


class StopState(str, Enum):
    CONTINUE = "CONTINUE"
    ENOUGH_EVIDENCE = "ENOUGH_EVIDENCE"
    ENOUGH_EVIDENCE_CONTESTED = "ENOUGH_EVIDENCE_CONTESTED"
    NO_OPEN_NEEDS = "NO_OPEN_NEEDS"
    NEEDS_BLOCKED = "NEEDS_BLOCKED"
    LEDGER_EXHAUSTED = "LEDGER_EXHAUSTED"
    BUDGET_EXHAUSTED = "BUDGET_EXHAUSTED"
    NO_NOVEL_EVIDENCE = "NO_NOVEL_EVIDENCE"
    CANDIDATES_EXHAUSTED = "CANDIDATES_EXHAUSTED"


class SelectionReason(str, Enum):
    OPEN_NEED_MATCH = "OPEN_NEED_MATCH"
    HIGH_PRIORITY_NEED = "HIGH_PRIORITY_NEED"
    SCOPE_EXACT = "SCOPE_EXACT"
    SOURCE_TYPE_MATCH = "SOURCE_TYPE_MATCH"
    NOVEL_EVIDENCE = "NOVEL_EVIDENCE"
    COUNTEREVIDENCE_REQUESTED = "COUNTEREVIDENCE_REQUESTED"
    COUNTEREVIDENCE_LEAD = "COUNTEREVIDENCE_LEAD"
    CONFLICT_ATTACHED = "CONFLICT_ATTACHED"
    STALE_BUT_RELEVANT = "STALE_BUT_RELEVANT"
    REFRESHED_CONTENT = "REFRESHED_CONTENT"
    FRESH = "FRESH"


class RejectionReason(str, Enum):
    DUPLICATE_CONTENT = "DUPLICATE_CONTENT"
    ALREADY_RETRIEVED = "ALREADY_RETRIEVED"
    NO_NEED_COVERAGE = "NO_NEED_COVERAGE"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"
    BUDGET_LIMIT = "BUDGET_LIMIT"
    SOURCE_RESTRICTED = "SOURCE_RESTRICTED"
    KNOWN_INVALIDATED = "KNOWN_INVALIDATED"
    LOW_MATCH = "LOW_MATCH"


KIND_DEFAULT_SOURCE_TYPES: dict[NeedKind, tuple[str, ...]] = {
    NeedKind.FACT: ("first_party_file", "documentation"),
    NeedKind.IMPLEMENTATION: ("first_party_file",),
    NeedKind.CONFIGURATION: ("configuration",),
    NeedKind.BEHAVIOUR: ("test_output", "documentation"),
    NeedKind.COUNTEREVIDENCE: (),
}


class CandidateProvenance(_Frozen):
    provider_id: str
    query: str
    retrieved_at: int | None = None
    candidate_rank: int | None = None

    @model_validator(mode="after")
    def _required(self) -> "CandidateProvenance":
        if not self.provider_id or not self.query:
            raise ValueError("provenance requires non-empty provider_id and query")
        return self


class CandidateEvidence(_Frozen):
    candidate_id: str
    source_id: str
    content: str
    content_hash: str
    source_type: str
    source_ref: str
    scope: Scope = Field(default_factory=Scope)
    created_at: int | None = None
    updated_at: int | None = None
    provenance: CandidateProvenance | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    access_classification: AccessClassification = AccessClassification.PUBLIC
    estimated_cost: int | None = None

    @model_validator(mode="after")
    def _validate(self) -> "CandidateEvidence":
        if compute_content_hash(self.content) != self.content_hash:
            raise ValueError(f"content_hash mismatch for candidate {self.candidate_id!r}")
        canonicalize_repo_path(self.source_ref)
        return self

    @property
    def effective_cost(self) -> int:
        return self.estimated_cost if self.estimated_cost is not None else len(self.content)

    @property
    def subject_key(self) -> str | None:
        value = self.metadata.get("subject_key")
        return value if isinstance(value, str) and value else None

    @property
    def value_summary(self) -> str | None:
        value = self.metadata.get("value_summary")
        return value if isinstance(value, str) and value else None

    @property
    def declared_conflicts_with(self) -> tuple[str, ...]:
        value = self.metadata.get("conflicts_with", ())
        if isinstance(value, str):
            return (value,)
        if isinstance(value, (list, tuple)):
            return tuple(str(v) for v in value)
        return ()

    @property
    def invalidated(self) -> bool:
        return bool(self.metadata.get("invalidated", False))

    @property
    def disclose_ref_safe(self) -> bool:
        return bool(self.metadata.get("disclose_ref_safe", False))


class EvidenceNeed(_Frozen):
    need_id: str
    kind: NeedKind
    description: str
    query_terms: tuple[str, ...]
    scope: Scope | None = None
    priority: NeedPriority = NeedPriority.P1
    status: NeedStatus = NeedStatus.OPEN
    required_source_types: tuple[str, ...] | None = None
    blocked_by: tuple[str, ...] = ()
    host_blocked: bool = False
    created_at: int = 0
    metadata: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _validate(self) -> "EvidenceNeed":
        if not self.need_id:
            raise ValueError("need_id must be non-empty")
        if not self.query_terms:
            raise ValueError(f"need {self.need_id!r} requires non-empty query_terms")
        return self


class EvidenceItem(_Frozen):
    candidate: CandidateEvidence
    cycle_id: int
    retrieved_at: int | None = None
    need_ids: tuple[str, ...] = ()
    reason_codes: tuple[str, ...] = ()
    novelty: Novelty = Novelty.NOVEL


class WithheldCounterpart(_Frozen):
    candidate_id: str
    source_id: str
    content_hash: str
    access_classification: AccessClassification
    source_ref: str | None = None


class ConflictRecord(_Frozen):
    conflict_id: str
    a_candidate_id: str
    b_candidate_id: str
    basis: ConflictBasis
    subject_key: str | None = None
    availability: ConflictAvailability
    withheld: WithheldCounterpart | None = None
    cycle_id: int = 0

    @model_validator(mode="after")
    def _validate(self) -> "ConflictRecord":
        if self.availability is ConflictAvailability.UNAVAILABLE and self.basis is not ConflictBasis.DECLARED:
            raise ValueError("UNAVAILABLE conflict requires a DECLARED basis")
        if self.availability is ConflictAvailability.WITHHELD and self.withheld is None:
            raise ValueError("WITHHELD conflict requires withheld counterpart metadata")
        if self.availability is not ConflictAvailability.WITHHELD and self.withheld is not None:
            raise ValueError("withheld metadata is only valid on WITHHELD conflicts")
        return self


class Budget(_Frozen):
    max_items: int | None = None
    max_total_chars: int | None = None
    max_rounds: int | None = None


class BudgetState(_Frozen):
    rounds_used: int = 0
    items_used: int = 0
    chars_used: int = 0
    ledger_capacity: int | None = None


class RetrievalHistoryEntry(_Frozen):
    cycle_id: int
    query: str
    selected_candidate_ids: tuple[str, ...] = ()
    covered_need_ids: tuple[str, ...] = ()
    rejected_count: int = 0
    cost_items: int = 0
    cost_chars: int = 0
    stop_state: StopState = StopState.CONTINUE


class RetrievalHistory(_Frozen):
    entries: tuple[RetrievalHistoryEntry, ...] = ()

    def appended(self, entry: RetrievalHistoryEntry) -> "RetrievalHistory":
        kept = self.entries[-(HISTORY_MAX_ENTRIES - 1):] if HISTORY_MAX_ENTRIES > 1 else ()
        return RetrievalHistory(entries=kept + (entry,))

    @property
    def last(self) -> RetrievalHistoryEntry | None:
        return self.entries[-1] if self.entries else None


class EvidenceState(_Frozen):
    needs: tuple[EvidenceNeed, ...] = ()
    evidence_items: tuple[EvidenceItem, ...] = ()
    conflicts: tuple[ConflictRecord, ...] = ()
    history: RetrievalHistory = Field(default_factory=RetrievalHistory)
    seen_content_hashes: tuple[str, ...] = ()
    budget: Budget = Field(default_factory=Budget)
    budget_state: BudgetState = Field(default_factory=BudgetState)


class RetrievalRequest(_Frozen):
    request_id: str
    query: str
    current_goal: str
    evidence_needs: tuple[EvidenceNeed, ...] = ()
    evidence_state: EvidenceState = Field(default_factory=EvidenceState)
    scope: Scope = Field(default_factory=Scope)
    budget: Budget = Field(default_factory=Budget)
    history: RetrievalHistory | None = None
    query_time: int | None = None

    @model_validator(mode="after")
    def _validate(self) -> "RetrievalRequest":
        if self.history is not None and self.history != self.evidence_state.history:
            raise ValueError("request.history must match evidence_state.history")
        if self.budget != self.evidence_state.budget:
            raise ValueError("request.budget must match evidence_state.budget")
        return self


class NeedStatusRecord(_Frozen):
    need_id: str
    status: NeedStatus


class Cost(_Frozen):
    items: int = 0
    chars: int = 0


class SelectedEvidence(_Frozen):
    candidate: CandidateEvidence
    reason_codes: tuple[SelectionReason, ...] = ()
    need_ids: tuple[str, ...] = ()
    novelty: Novelty = Novelty.NOVEL
    provenance: CandidateProvenance
    conflict_context: tuple[str, ...] = ()


class RejectionRecord(_Frozen):
    candidate_id: str
    reason_codes: tuple[RejectionReason, ...]


class SelectionDecision(_Frozen):
    cycle_id: int
    selected: tuple[SelectedEvidence, ...] = ()
    rejected: tuple[RejectionRecord, ...] = ()
    conflicts: tuple[ConflictRecord, ...] = ()
    cost: Cost = Field(default_factory=Cost)


class BlockedEntry(_Frozen):
    need_id: str
    blocked_reason: BlockedReason
    blocked_by: tuple[str, ...] = ()


class StopDecision(_Frozen):
    state: StopState
    contested_need_ids: tuple[str, ...] = ()
    blocked_summary: tuple[BlockedEntry, ...] = ()
    remaining_need_ids: tuple[str, ...] = ()
    reason_codes: tuple[str, ...] = ()


class RetrievalBundle(_Frozen):
    request_id: str
    cycle_id: int
    query: str
    selected_items: tuple[SelectedEvidence, ...] = ()
    attached_conflicts: tuple[ConflictRecord, ...] = ()
    covered_needs: tuple[NeedStatusRecord, ...] = ()
    remaining_needs: tuple[NeedStatusRecord, ...] = ()
    rejected_candidates: tuple[RejectionRecord, ...] = ()
    cost: Cost = Field(default_factory=Cost)
    stop_decision: StopDecision
    policy_version: str = RETRIEVAL_POLICY_VERSION
    candidate_schema_version: str = CANDIDATE_SCHEMA_VERSION


class AuditItem(_Frozen):
    candidate_id: str
    source_id: str
    source_ref: str
    content_hash: str
    byte_length: int
    access_classification: AccessClassification
    reason_codes: tuple[str, ...] = ()
    need_ids: tuple[str, ...] = ()
    novelty: Novelty = Novelty.NOVEL
    provenance: CandidateProvenance


class RetrievalBundleRecord(_Frozen):
    request_id: str
    cycle_id: int
    policy_version: str
    candidate_schema_version: str
    plan_revision: str
    selected_items: tuple[AuditItem, ...] = ()
    attached_conflicts: tuple[ConflictRecord, ...] = ()
    covered_needs: tuple[NeedStatusRecord, ...] = ()
    remaining_needs: tuple[NeedStatusRecord, ...] = ()
    rejected_candidates: tuple[RejectionRecord, ...] = ()
    cost: Cost = Field(default_factory=Cost)
    stop_decision: StopDecision
