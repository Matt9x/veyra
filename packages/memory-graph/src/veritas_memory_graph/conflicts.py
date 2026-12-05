"""Conflict engine — pairwise ConflictSets over CONTRADICTS edges.

One CONTRADICTS edge = one ConflictSet. Connected components are NEVER merged
(a contradiction cycle yields three pairwise sets). No LLM, no heuristic
winner, no silent resolution: resolution_status is lifecycle-truth only.
"""

from __future__ import annotations

from veritas_memory_graph import contracts as C
from veritas_memory_graph.store import Store


class ConflictService:
    def __init__(self, store: Store, clock: C.Clock):
        self._store = store
        self._clock = clock

    def _at(self, at_time: str | None) -> str:
        return C.normalize_time(at_time) if at_time else C.normalize_time(self._clock())

    def conflicts(
        self,
        *,
        active_only: bool = True,
        scope: str | None = None,
        at_time: str | None = None,
    ) -> list:
        at = self._at(at_time)
        if scope is not None:
            C.validate_scope(scope)
        sets = []
        for row in self._store.all_relations(C.RelationKind.CONTRADICTS.value):
            cs = self._build(row, at)
            if active_only and cs.resolution_status != C.ResolutionStatus.UNRESOLVED:
                continue
            if scope is not None and not any(
                C.scope_is_ancestor_or_self(c.scope, scope) for c in cs.claims
            ):
                continue
            sets.append(cs)
        sets.sort(key=lambda cs: cs.conflict_id)
        return sets

    def conflicts_for_claim(self, claim_id: str, at_time: str | None = None) -> list:
        """Pairwise conflict sets in which claim_id participates (used by
        retrieval attachment). Includes inactive-rival sets so retrieval can
        flag them; callers filter by resolution status as needed."""
        at = self._at(at_time)
        sets = []
        for row in self._store.relations_for(
            claim_id, C.RelationKind.CONTRADICTS.value
        ):
            other = row["dst_id"] if row["src_id"] == claim_id else row["src_id"]
            lo, hi = C.canonical_pair(row["src_id"], row["dst_id"])
            full = self._store.get_relation_by_pair(
                C.RelationKind.CONTRADICTS.value, lo, hi
            )
            sets.append(self._build(full, at))
        sets.sort(key=lambda cs: cs.conflict_id)
        return sets

    # -- construction ---------------------------------------------------------

    def _build(self, edge_row, at: str) -> C.ConflictSet:
        evidence = self._store.row_to_relation(edge_row)
        a_row = self._store.get_claim_row(evidence.src_id)
        b_row = self._store.get_claim_row(evidence.dst_id)
        a, b = self._store.row_to_claim(a_row), self._store.row_to_claim(b_row)
        claims = (a, b) if a.id <= b.id else (b, a)
        conflict_id = C.conflict_id_for(a.id, b.id)

        status_a = C.effective_status(a, at)
        status_b = C.effective_status(b, at)
        overlap = C.intervals_overlap(a, b)
        scope_rel = C.scope_relation(a.scope, b.scope)

        resolution = self._resolution(status_a, status_b)
        codes = [C.ConflictExplanationCode.CONTRADICTION_ASSERTED]
        codes.append({
            C.ScopeRelation.SAME: C.ConflictExplanationCode.SCOPE_SAME,
            C.ScopeRelation.ANCESTOR: C.ConflictExplanationCode.SCOPE_ANCESTOR,
            C.ScopeRelation.DISJOINT: C.ConflictExplanationCode.SCOPE_DISJOINT,
        }[scope_rel])
        codes.append(
            C.ConflictExplanationCode.TEMPORAL_OVERLAP if overlap
            else C.ConflictExplanationCode.TEMPORAL_OVERLAP_NONE
        )
        codes.append(C.ConflictExplanationCode[resolution.value])

        return C.ConflictSet(
            conflict_id=conflict_id,
            claims=claims,
            evidence=evidence,
            scope_relation=scope_rel,
            temporal_overlap=overlap,
            resolution_status=resolution,
            explanation_codes=tuple(codes),
        )

    @staticmethod
    def _resolution(status_a: C.EffectiveStatus,
                    status_b: C.EffectiveStatus) -> C.ResolutionStatus:
        """Lifecycle-truthful resolution. NOT_YET_VALID leaves UNRESOLVED:
        nothing has held yet, so nothing is resolved (MEMORY-SEMANTICS §7)."""
        statuses = (status_a, status_b)
        if C.EffectiveStatus.RETRACTED in statuses:
            return C.ResolutionStatus.RESOLVED_BY_RETRACTION
        if C.EffectiveStatus.SUPERSEDED in statuses:
            return C.ResolutionStatus.RESOLVED_BY_SUPERSESSION
        if C.EffectiveStatus.EXPIRED in statuses:
            return C.ResolutionStatus.RESOLVED_BY_EXPIRY
        return C.ResolutionStatus.UNRESOLVED
