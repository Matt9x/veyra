"""Retrieval — the frozen deterministic 5-stage pipeline.

    1. FTS MATCH (the ONLY source of primary candidates)
    2. scope visibility FILTER
    3. temporal/status FILTER
    4. deterministic rank  (fts_rank ASC, scope_rank ASC, claim_id ASC)
    5. 1-hop relation-neighborhood attachment (post-ranking graph walk)

Scope alone NEVER creates a candidate. Zero FTS hits -> empty bundle.
fts_rank is the raw SQLite bm25 value: LOWER = BETTER. Absolute values are
not research evidence. Ranking uses no confidence, no recency, no source
authority. Contradiction rivals are always attached — lexical rank cannot
suppress them.
"""

from __future__ import annotations

import re
from dataclasses import replace as dc_replace

from veritas_memory_graph import contracts as C
from veritas_memory_graph.conflicts import ConflictService
from veritas_memory_graph.store import Store

_TOKEN_RE = re.compile(r"\w+", re.UNICODE)
_MAX_TERMS = 16

# Attachment priority (frozen local decision B, MEMORY-SEMANTICS §4.2):
# contradiction context precedes SUPPORTS context; ties by claim_id.
_PRIORITY = {
    C.RelationKind.CONTRADICTS: 0,
    C.RelationKind.SUPPORTS: 1,
    C.RelationKind.CAUSED_BY: 2,
    C.RelationKind.DERIVED_FROM: 3,
}


def build_fts_query(query: str) -> str | None:
    """Query text -> AND-ed quoted terms. FTS syntax characters are never
    interpreted. None when the query has no usable terms."""
    tokens = _TOKEN_RE.findall(query or "")[:_MAX_TERMS]
    if not tokens:
        return None
    return " ".join(f'"{t}"' for t in tokens)


class RetrievalService:
    def __init__(self, store: Store, clock: C.Clock, conflicts: ConflictService):
        self._store = store
        self._clock = clock
        self._conflicts = conflicts

    def retrieve(
        self,
        query: str,
        *,
        scope: str | None = None,
        at_time: str | None = None,
        limit: int = 10,
        include_inactive: bool = False,
    ) -> C.RetrievalBundle:
        if scope is not None:
            C.validate_scope(scope)
        at = C.normalize_time(at_time) if at_time else C.normalize_time(self._clock())

        # -- stage 1: FTS MATCH (only candidate source) ------------------------
        fts_query = build_fts_query(query)
        if fts_query is None:
            return self._bundle(query, scope, at, limit, (), ())
        hits = self._store.fts_search(fts_query)
        if not hits:
            return self._bundle(query, scope, at, limit, (), ())
        rows = self._store.claims_by_rowids([r["rowid"] for r in hits])
        rank_by_rowid = {r["rowid"]: r["fts_rank"] for r in hits}

        # -- stage 2: scope visibility filter -----------------------------------
        scoped = []
        for row in rows:
            claim = self._store.row_to_claim(row)
            if C.scope_is_ancestor_or_self(claim.scope, scope):
                scoped.append((claim, rank_by_rowid[row["rowid"]]))

        # -- stage 3: temporal/status filter ------------------------------------
        admitted = []
        for claim, rank in scoped:
            eff = C.effective_status(claim, at)
            if eff == C.EffectiveStatus.ACTIVE or include_inactive:
                admitted.append((claim, rank, eff))

        # -- stage 4: deterministic rank ------------------------------------------
        admitted.sort(key=lambda t: (
            t[1],                                        # fts_rank ASC (lower=better)
            C.scope_ancestor_depth(t[0].scope, scope),   # scope_rank ASC
            t[0].id,                                     # claim_id ASC
        ))
        admitted = admitted[:limit]

        # -- stage 5: 1-hop relation-neighborhood attachment ----------------------
        primary_ids = {claim.id for claim, _, _ in admitted}
        results: list[C.RetrievalResult] = []
        conflict_sets: dict[str, C.ConflictSet] = {}
        attached_rivals: dict[str, C.RetrievalResult] = {}

        for claim, rank, eff in admitted:
            base = self._result_for(claim, fts_rank=rank, scope=scope, at=at, eff=eff)
            context, attach_codes, conflict_ids, sets = self._neighborhood(
                claim, scope=scope, at=at, primary_ids=primary_ids
            )
            for cs in sets:
                conflict_sets.setdefault(cs.conflict_id, cs)
            rival_results = self._attach_active_rivals(
                claim, scope=scope, at=at, primary_ids=primary_ids,
                attached_rivals=attached_rivals, conflict_sets=conflict_sets,
            )
            results.append(dc_replace(
                base,
                relation_context=tuple(context),
                reason_codes=tuple(base.reason_codes) + tuple(attach_codes),
                conflicts=tuple(dict.fromkeys(conflict_ids)),
            ))
            results.extend(rival_results)

        # attached rivals after all primaries, deterministic order (decision B)
        n_primary = len(admitted)
        results = (results[:n_primary]
                   + sorted(results[n_primary:], key=lambda r: r.claim.id))

        return self._bundle(query, scope, at, limit, tuple(results),
                            tuple(sorted(conflict_sets.values(),
                                         key=lambda cs: cs.conflict_id)))

    # -- result construction ------------------------------------------------------

    def _result_for(self, claim: C.Claim, *, fts_rank, scope, at, eff) -> C.RetrievalResult:
        scope_match = self._scope_match(claim.scope, scope)
        reasons = [C.Reason(C.ReasonCode.LEXICAL_MATCH)]
        if scope_match == "EXACT":
            reasons.append(C.Reason(C.ReasonCode.SCOPE_EXACT))
        elif scope_match == "UNFILTERED":
            reasons.append(C.Reason(C.ReasonCode.SCOPE_UNFILTERED))
        elif scope_match.startswith("ANCESTOR:"):
            reasons.append(C.Reason(C.ReasonCode.SCOPE_ANCESTOR,
                                    {"claim_scope": scope_match.split(":", 1)[1]}))
        if eff == C.EffectiveStatus.ACTIVE:
            reasons.append(C.Reason(C.ReasonCode.ACTIVE_AT_QUERY_TIME,
                                    {"at_time": at}))
        else:
            reasons.extend(self._inactive_reasons(claim, eff))
        return C.RetrievalResult(
            claim=claim, fts_rank=fts_rank, scope_match=scope_match,
            temporal_status=eff, relation_context=(), conflicts=(),
            reason_codes=tuple(reasons), attached_via=None,
        )

    @staticmethod
    def _inactive_reasons(claim: C.Claim, eff: C.EffectiveStatus) -> list:
        if eff == C.EffectiveStatus.SUPERSEDED:
            params = {"id": claim.superseded_by}
            code = C.ReasonCode.SUPERSEDED_BY
        elif eff == C.EffectiveStatus.EXPIRED:
            params = {"ts": claim.valid_until}
            code = C.ReasonCode.EXPIRED_AT
        elif eff == C.EffectiveStatus.RETRACTED:
            params = {"ts": claim.retracted_at}
            code = C.ReasonCode.RETRACTED_AT
        elif eff == C.EffectiveStatus.NOT_YET_VALID:
            params = {"ts": claim.valid_from}
            code = C.ReasonCode.NOT_YET_VALID_UNTIL
        else:
            return []
        return [C.Reason(code, params)]

    def _scope_match(self, claim_scope: str, scope: str | None) -> str:
        if scope is None:
            return "UNFILTERED"
        if claim_scope == scope:
            return "EXACT"
        if C.scope_is_ancestor_or_self(claim_scope, scope):
            return f"ANCESTOR:{claim_scope}"
        return "OUTSIDE_SCOPE"  # possible only for attached rivals

    # -- attachment -----------------------------------------------------------------

    def _neighborhood(self, claim: C.Claim, *, scope, at, primary_ids):
        """1-hop walk from a primary result: returns (context_entries,
        attachment_reason_codes, conflict_ids, conflict_sets). CONTRADICTION
        first (decision B); inactive rivals become context entries. Codes
        returned are attachment-specific only; primary codes are kept by the
        caller."""
        context: list[C.RelationContext] = []
        seen: set = set()
        attach_codes: list[C.Reason] = []
        conflict_ids: list[str] = []
        sets: list[C.ConflictSet] = []

        # CONTRADICTS first
        for cs in self._conflicts.conflicts_for_claim(claim.id, at_time=at):
            other = cs.claims[1] if cs.claims[0].id == claim.id else cs.claims[0]
            sets.append(cs)
            conflict_ids.append(cs.conflict_id)
            if other.id in primary_ids:
                continue  # rival is itself a primary hit (M04 shape)
            if cs.resolution_status == C.ResolutionStatus.UNRESOLVED:
                # active rival -> full attached result (added by caller)
                attach_codes.append(C.Reason(C.ReasonCode.CONFLICT_UNRESOLVED,
                                             {"conflict_id": cs.conflict_id}))
            else:
                if (C.RelationKind.CONTRADICTS, other.id) not in seen:
                    seen.add((C.RelationKind.CONTRADICTS, other.id))
                    context.append(C.RelationContext(
                        kind=C.RelationKind.CONTRADICTS, direction="OTHER",
                        claim=other))
                    attach_codes.append(C.Reason(C.ReasonCode.CONTRADICTION_INACTIVE,
                                                 {"claim_id": other.id}))

        for kind, in_dir, out_dir, code in (
            # in_dir: other edge-endpoint direction when claim is edge dst;
            # out_dir: when claim is edge src. A CAUSED_BY B => A points to its
            # cause; A DERIVED_FROM B => A points to its source.
            (C.RelationKind.SUPPORTS, "IN", "OUT",
             C.ReasonCode.SUPPORTED_BY_ATTACHED),
            (C.RelationKind.CAUSED_BY, "TO_EFFECT", "TO_CAUSE",
             C.ReasonCode.CAUSAL_CONTEXT_ATTACHED),
            (C.RelationKind.DERIVED_FROM, "FROM", "TO_SOURCE",
             C.ReasonCode.DERIVED_FROM_ATTACHED),
        ):
            added = False
            for row in self._store.relations_for(claim.id, kind.value):
                if row["src_id"] == claim.id:
                    other_id, direction = row["dst_id"], out_dir
                else:
                    other_id, direction = row["src_id"], in_dir
                if (kind, other_id) in seen or other_id in primary_ids:
                    continue
                seen.add((kind, other_id))
                other_row = self._store.get_claim_row(other_id)
                if other_row is None:
                    continue
                context.append(C.RelationContext(
                    kind=kind, direction=direction,
                    claim=self._store.row_to_claim(other_row)))
                added = True
            if added:
                attach_codes.append(C.Reason(code))

        context.sort(key=lambda rc: (_PRIORITY[rc.kind], rc.claim.id))
        return context, attach_codes, conflict_ids, sets

    def _attach_active_rivals(self, claim: C.Claim, *, scope, at, primary_ids,
                              attached_rivals: dict, conflict_sets: dict) -> list:
        """Active contradiction rivals become full attached results."""
        out = []
        for cs in self._conflicts.conflicts_for_claim(claim.id, at_time=at):
            other = cs.claims[1] if cs.claims[0].id == claim.id else cs.claims[0]
            if other.id in primary_ids:
                continue
            if cs.resolution_status != C.ResolutionStatus.UNRESOLVED:
                continue  # inactive rival -> context entry, not a result
            if other.id in attached_rivals:
                continue
            rival_row = self._store.get_claim_row(other.id)
            if rival_row is None:
                continue
            rival = self._store.row_to_claim(rival_row)
            eff = C.effective_status(rival, at)
            rival_result = C.RetrievalResult(
                claim=rival,
                fts_rank=None,
                scope_match=self._scope_match(rival.scope, scope),
                temporal_status=eff,
                relation_context=(),
                conflicts=(cs.conflict_id,),
                reason_codes=(
                    C.Reason(C.ReasonCode.CONTRADICTION_ATTACHED, {"via": claim.id}),
                    C.Reason(C.ReasonCode.CONFLICT_UNRESOLVED,
                             {"conflict_id": cs.conflict_id}),
                    C.Reason(C.ReasonCode.ACTIVE_AT_QUERY_TIME, {"at_time": at}),
                ),
                attached_via="CONTRADICTION_ATTACHED",
            )
            attached_rivals[other.id] = rival_result
            out.append(rival_result)
        return out

    @staticmethod
    def _bundle(query, scope, at, limit, results, conflict_sets):
        return C.RetrievalBundle(
            query=query, scope=scope, at_time=at, limit=limit,
            results=tuple(results), conflict_sets=tuple(conflict_sets),
        )
