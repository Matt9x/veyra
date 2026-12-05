"""Stop policy: nine frozen states, evaluated in order.

Authority: PLAN.md v0.1-closure1.1 §18 (Closures 1, 2; 1.1.1, 1.1.3).
STOP != TASK COMPLETE (In07). Never connect this to any DONE authority.
"""

from __future__ import annotations

from .contracts import (
    Budget,
    BudgetState,
    EvidenceState,
    NeedStatus,
    StopDecision,
    StopState,
)
from .evidence import required_needs, stop_summary_fields


def budget_exhausted(budget: Budget, budget_state: BudgetState) -> bool:
    if budget.max_rounds is not None and budget_state.rounds_used >= budget.max_rounds:
        return True
    if budget.max_items is not None and budget_state.items_used >= budget.max_items:
        return True
    if budget.max_total_chars is not None and budget_state.chars_used >= budget.max_total_chars:
        return True
    return False


def should_continue(state: EvidenceState) -> StopDecision:
    """Evaluate the post-update state. With no history entry the state is
    pre-cycle and (when open needs remain) yields CONTINUE."""
    required = required_needs(state)

    if not state.needs:
        return StopDecision(state=StopState.NO_OPEN_NEEDS, reason_codes=(StopState.NO_OPEN_NEEDS.value,))

    contested, blocked, remaining = stop_summary_fields(state)

    if all(n.status is NeedStatus.COVERED for n in required) and not contested:
        return StopDecision(state=StopState.ENOUGH_EVIDENCE, reason_codes=(StopState.ENOUGH_EVIDENCE.value,))

    if required and all(n.status in (NeedStatus.COVERED, NeedStatus.CONTESTED) for n in required):
        return StopDecision(
            state=StopState.ENOUGH_EVIDENCE_CONTESTED,
            contested_need_ids=contested,
            reason_codes=(StopState.ENOUGH_EVIDENCE_CONTESTED.value,),
        )

    not_covered = [n for n in required if n.status in (NeedStatus.OPEN, NeedStatus.BLOCKED)]
    if not_covered and all(n.status is NeedStatus.BLOCKED for n in not_covered):
        return StopDecision(
            state=StopState.NEEDS_BLOCKED,
            blocked_summary=blocked,
            remaining_need_ids=remaining,
            reason_codes=(StopState.NEEDS_BLOCKED.value,),
        )

    capacity = state.budget_state.ledger_capacity
    if capacity is not None and len(state.seen_content_hashes) >= capacity:
        return StopDecision(
            state=StopState.LEDGER_EXHAUSTED,
            remaining_need_ids=remaining,
            reason_codes=(StopState.LEDGER_EXHAUSTED.value,),
        )

    open_exists = any(n.status is NeedStatus.OPEN for n in required)
    if open_exists:
        last = state.history.last
        if budget_exhausted(state.budget, state.budget_state):
            return StopDecision(
                state=StopState.BUDGET_EXHAUSTED,
                remaining_need_ids=remaining,
                reason_codes=(StopState.BUDGET_EXHAUSTED.value,),
            )
        if last is not None:
            considered = len(last.selected_candidate_ids) + last.rejected_count
            if considered > 0 and len(last.selected_candidate_ids) == 0:
                return StopDecision(
                    state=StopState.NO_NOVEL_EVIDENCE,
                    remaining_need_ids=remaining,
                    reason_codes=(StopState.NO_NOVEL_EVIDENCE.value,),
                )
            if considered == 0:
                return StopDecision(
                    state=StopState.CANDIDATES_EXHAUSTED,
                    remaining_need_ids=remaining,
                    reason_codes=(StopState.CANDIDATES_EXHAUSTED.value,),
                )

    return StopDecision(state=StopState.CONTINUE, remaining_need_ids=remaining, reason_codes=(StopState.CONTINUE.value,))
