"""Explainability — structured reason codes are AUTHORITATIVE; prose is a
derived convenience rendering and is never machine truth."""

from __future__ import annotations

from veritas_memory_graph import contracts as C

_RESULT_TEMPLATES = {
    C.ReasonCode.LEXICAL_MATCH: "matched the query terms",
    C.ReasonCode.SCOPE_EXACT: "scope exactly matches the query scope",
    C.ReasonCode.SCOPE_ANCESTOR:
        "claim scope '{claim_scope}' is an ancestor of the query scope",
    C.ReasonCode.SCOPE_UNFILTERED: "no scope filter was applied",
    C.ReasonCode.ACTIVE_AT_QUERY_TIME: "active at query time {at_time}",
    C.ReasonCode.NOT_YET_VALID_UNTIL: "not yet valid before {ts}",
    C.ReasonCode.EXPIRED_AT: "expired at {ts}",
    C.ReasonCode.SUPERSEDED_BY: "superseded by claim {id}",
    C.ReasonCode.RETRACTED_AT: "retracted at {ts}",
    C.ReasonCode.CONTRADICTION_ATTACHED:
        "attached as the competing side of a contradiction asserted by claim {via}",
    C.ReasonCode.CONTRADICTION_INACTIVE:
        "contradicts claim {claim_id}, which is no longer active",
    C.ReasonCode.CONFLICT_UNRESOLVED:
        "participates in unresolved conflict {conflict_id}",
    C.ReasonCode.SUPPORTED_BY_ATTACHED: "supporting claims are attached",
    C.ReasonCode.CAUSAL_CONTEXT_ATTACHED: "causal context is attached",
    C.ReasonCode.DERIVED_FROM_ATTACHED: "derivation lineage is attached",
}

_CONFLICT_TEMPLATES = {
    C.ConflictExplanationCode.CONTRADICTION_ASSERTED:
        "a CONTRADICTS edge is explicitly asserted between the two claims",
    C.ConflictExplanationCode.TEMPORAL_OVERLAP:
        "the claims' validity intervals overlap",
    C.ConflictExplanationCode.TEMPORAL_OVERLAP_NONE:
        "the claims' validity intervals do not overlap",
    C.ConflictExplanationCode.SCOPE_SAME: "both claims share one scope",
    C.ConflictExplanationCode.SCOPE_ANCESTOR: "one claim's scope contains the other",
    C.ConflictExplanationCode.SCOPE_DISJOINT:
        "the claims live in disjoint scopes (contextual conflict)",
    C.ConflictExplanationCode.UNRESOLVED:
        "the conflict is UNRESOLVED: both claims are currently active and no "
        "winner is selected",
    C.ConflictExplanationCode.RESOLVED_BY_SUPERSESSION:
        "resolved: one side was superseded",
    C.ConflictExplanationCode.RESOLVED_BY_RETRACTION:
        "resolved: one side was retracted",
    C.ConflictExplanationCode.RESOLVED_BY_EXPIRY: "resolved: one side expired",
}


class ExplainService:
    def explain(self, target) -> C.Explanation:
        if isinstance(target, C.RetrievalResult):
            return self._explain_result(target)
        if isinstance(target, C.ConflictSet):
            return self._explain_conflict(target)
        raise C.MemoryGraphError(
            "explain() accepts a RetrievalResult or ConflictSet, got "
            f"{type(target).__name__}"
        )

    def _explain_result(self, result: C.RetrievalResult) -> C.Explanation:
        structured = list(result.reason_codes)
        lines = []
        for reason in result.reason_codes:
            template = _RESULT_TEMPLATES.get(reason.code)
            if template is None:
                lines.append(f"{reason.code}")
                continue
            try:
                lines.append(f"{reason.code}: " + template.format(**reason.params))
            except (KeyError, IndexError):
                lines.append(f"{reason.code}: " + template)
        if result.attached_via:
            lines.append(
                "NOTE: this claim was attached by the conflict-surfacing rule, "
                "not by lexical match."
            )
        return C.Explanation(
            target="retrieval_result", structured=tuple(structured),
            prose="\n".join(lines),
        )

    def _explain_conflict(self, conflict: C.ConflictSet) -> C.Explanation:
        structured = [
            C.Reason(code.value) for code in conflict.explanation_codes
        ]
        ids = [c.id for c in conflict.claims]
        lines = [
            f"Conflict {conflict.conflict_id} between {ids[0]} and {ids[1]}:",
        ]
        for code in conflict.explanation_codes:
            template = _CONFLICT_TEMPLATES.get(code, str(code.value))
            lines.append(f"- {code.value}: {template}")
        lines.append(
            "The engine preserves both sides and does not decide which is true."
        )
        return C.Explanation(
            target="conflict_set", structured=tuple(structured),
            prose="\n".join(lines),
        )
