"""Scope lattice, need matching, lexical scoring, and the lexicographic rank key.

Authority: PLAN.md v0.1-closure1.1 §5, §9, §12 (Closure-6, 1.1.2, R0-A, Closure-7).
"""

from __future__ import annotations

from dataclasses import dataclass

from .contracts import (
    CandidateEvidence,
    EvidenceNeed,
    FRESHNESS_THRESHOLD,
    JACCARD_NEAR_DUPLICATE_THRESHOLD,
    KIND_DEFAULT_SOURCE_TYPES,
    LEXICAL_HIGH_COVERAGE,
    MATCH_THRESHOLD,
    NeedKind,
    NeedStatus,
    Scope,
    ScopeRelation,
    normalize_content,
    path_matches_prefix,
    tokenize,
)


def scope_normalize(scope: Scope) -> Scope:
    return scope


def _paths_within(candidate: Scope, request: Scope) -> bool:
    if request.path_prefixes is None:
        return True
    if not candidate.path_prefixes:
        return False
    return all(
        any(path_matches_prefix(cp, rp) for rp in request.path_prefixes)
        for cp in candidate.path_prefixes
    )


def scope_within(candidate: Scope, request: Scope) -> bool:
    """Candidate within request scope (component-wise, fail-closed on paths)."""
    if request.project is not None and candidate.project != request.project:
        return False
    if not _paths_within(candidate, request):
        return False
    if request.source_types is not None and not set(candidate.source_types or ()) <= set(
        request.source_types
    ):
        return False
    if request.tags is not None and not set(candidate.tags or ()) <= set(request.tags):
        return False
    return True


def candidate_paths(candidate: CandidateEvidence) -> tuple[str, ...]:
    return candidate.scope.path_prefixes or ()


def scope_relation(candidate: CandidateEvidence, effective: Scope) -> ScopeRelation:
    if not scope_within(candidate.scope, effective):
        return ScopeRelation.OUT_OF_SCOPE
    paths = candidate_paths(candidate)
    exact_prefix = bool(
        effective.path_prefixes
        and len(paths) == 1
        and any(paths[0] == ep for ep in effective.path_prefixes)
    )
    if scope_normalize(candidate.scope) == scope_normalize(effective) or exact_prefix:
        return ScopeRelation.EXACT
    return ScopeRelation.CONTAINED


def scope_tier(relation: ScopeRelation) -> int:
    return 2 if relation is ScopeRelation.EXACT else 1


def lexical_score(query_terms: tuple[str, ...], content: str) -> tuple[float, int]:
    """Returns (coverage, bucket). Bucket: 3 exact phrase, 2 coverage>=0.75,
    1 coverage>=0.5 with >=1 term, else 0."""
    terms = [t.lower() for t in query_terms]
    tokens = tokenize(content)
    matched = sum(1 for t in terms if t in tokens)
    coverage = matched / len(terms) if terms else 0.0
    normalized = " ".join(content.lower().split())
    phrase = " ".join(terms) in normalized
    if phrase:
        bucket = 3
    elif coverage >= LEXICAL_HIGH_COVERAGE:
        bucket = 2
    elif coverage >= MATCH_THRESHOLD and matched >= 1:
        bucket = 1
    else:
        bucket = 0
    return coverage, bucket


def freshness_tier(candidate: CandidateEvidence, query_time: int | None) -> tuple[int, str | None]:
    """(tier, code): FRESH=2, UNKNOWN=1, STALE=0. Codes: FRESH, STALE_BUT_RELEVANT."""
    if candidate.updated_at is None or query_time is None:
        return 1, None
    if query_time - candidate.updated_at <= FRESHNESS_THRESHOLD:
        return 2, "FRESH"
    return 0, "STALE_BUT_RELEVANT"


def jaccard(a: frozenset[str], b: frozenset[str]) -> float:
    if not a and not b:
        return 1.0
    union = a | b
    return len(a & b) / len(union) if union else 1.0


def near_duplicate(a: CandidateEvidence, b: CandidateEvidence) -> bool:
    if a.content_hash == b.content_hash:
        return True
    if normalize_content(a.content) == normalize_content(b.content):
        return True
    if jaccard(tokenize(a.content), tokenize(b.content)) >= JACCARD_NEAR_DUPLICATE_THRESHOLD:
        return True
    return False


@dataclass(frozen=True)
class NeedMatch:
    need_id: str
    priority_rank: int
    scope: ScopeRelation
    source_satisfied: bool
    explicit_source_types: bool
    bucket: int
    coverage: float
    counterevidence: bool
    requires_fresh_check: bool

    @property
    def matched(self) -> bool:
        return self.bucket >= 1


def required_source_types(need: EvidenceNeed) -> tuple[str, ...]:
    if need.required_source_types is not None:
        return need.required_source_types
    return KIND_DEFAULT_SOURCE_TYPES[need.kind]


def match_need(
    candidate: CandidateEvidence,
    need: EvidenceNeed,
    request_scope: Scope,
    query_time: int | None = None,
) -> NeedMatch | None:
    """None means the candidate cannot serve this need at all (scope or
    source-type failure). A NeedMatch with bucket 0 is a weak match (LOW_MATCH)."""
    effective = need.scope if need.scope is not None else request_scope
    relation = scope_relation(candidate, effective)
    if relation is ScopeRelation.OUT_OF_SCOPE:
        return None
    required = required_source_types(need)
    source_satisfied = not required or candidate.source_type in required
    if not source_satisfied:
        return None
    coverage, bucket = lexical_score(need.query_terms, candidate.content)
    return NeedMatch(
        need_id=need.need_id,
        priority_rank=int(need.priority),
        scope=relation,
        source_satisfied=source_satisfied,
        explicit_source_types=need.required_source_types is not None,
        bucket=bucket,
        coverage=coverage,
        counterevidence=need.kind is NeedKind.COUNTEREVIDENCE,
        requires_fresh_check=bool(need.metadata.get("requires_fresh_check", False)),
    )


def open_need_matches(
    candidate: CandidateEvidence,
    needs: tuple[EvidenceNeed, ...],
    request_scope: Scope,
    query_time: int | None = None,
) -> list[NeedMatch]:
    matches = []
    for need in needs:
        if need.status is not NeedStatus.OPEN:
            continue
        m = match_need(candidate, need, request_scope, query_time)
        if m is not None:
            matches.append(m)
    return matches


def rank_key(
    matches: list[NeedMatch],
    candidate: CandidateEvidence,
    novelty: int,
    counterevidence_bonus: int,
    query_time: int | None,
) -> tuple:
    """Lexicographic sort key (ascending). PLAN.md §12 elements 1-10."""
    matched = [m for m in matches if m.matched]
    min_rank = min(m.priority_rank for m in matched)
    distinct = len({m.need_id for m in matched})
    scope_best = max(scope_tier(m.scope) for m in matched)
    source_ok = 1 if any(m.source_satisfied for m in matched) else 0
    lex_best = max(m.bucket for m in matched)
    fresh, _ = freshness_tier(candidate, query_time)
    # Ascending sort. Lower-is-better elements (priority rank element 1, cost
    # element 9) stay positive; higher-is-better elements are negated.
    return (
        min_rank,
        -distinct,
        -scope_best,
        -source_ok,
        -novelty,
        -counterevidence_bonus,
        -lex_best,
        -fresh,
        candidate.effective_cost,
        candidate.candidate_id,
    )
