"""Evidence state operations: blocked-reason precedence, coverage/contested/blocked
transitions, the monotonic novelty ledger, and update_state.

Authority: PLAN.md v0.1-closure1.1 §7, §11, §13 (Closure-8, 1.1.1, 1.1.3, R0-B).
"""

from __future__ import annotations

from .contracts import (
    AccessClassification,
    BlockedEntry,
    BlockedReason,
    ConflictAvailability,
    ConflictRecord,
    Cost,
    EvidenceItem,
    EvidenceNeed,
    EvidenceState,
    NeedStatus,
    RetrievalBundle,
    RetrievalHistoryEntry,
    SelectionReason,
    SelectedEvidence,
    is_required,
)


def needs_by_id(state: EvidenceState) -> dict[str, EvidenceNeed]:
    return {n.need_id: n for n in state.needs}


def required_needs(state: EvidenceState) -> list[EvidenceNeed]:
    return [n for n in state.needs if is_required(n.priority)]


def open_required_needs(state: EvidenceState) -> list[EvidenceNeed]:
    return [n for n in required_needs(state) if n.status is NeedStatus.OPEN]


def blocked_reason_for(need: EvidenceNeed, by_id: dict[str, EvidenceNeed]) -> BlockedReason | None:
    """R0-B precedence over DIRECT prerequisites only, no recursion:
    HOST > CONFLICT (direct prerequisite CONTESTED) > DEPENDENCY (direct
    prerequisite OPEN or BLOCKED)."""
    if need.host_blocked:
        return BlockedReason.HOST
    direct = [by_id[dep] for dep in need.blocked_by if dep in by_id]
    if any(n.status is NeedStatus.CONTESTED for n in direct):
        return BlockedReason.CONFLICT
    if any(n.status in (NeedStatus.OPEN, NeedStatus.BLOCKED) for n in direct):
        return BlockedReason.DEPENDENCY
    return None


def known_hashes(state: EvidenceState) -> frozenset[str]:
    held = {item.candidate.content_hash for item in state.evidence_items}
    return frozenset(state.seen_content_hashes) | held


def is_known_hash(state: EvidenceState, content_hash: str) -> bool:
    return content_hash in known_hashes(state)


def covering_item_ids(state: EvidenceState) -> dict[str, set[str]]:
    covering: dict[str, set[str]] = {n.need_id: set() for n in state.needs}
    for item in state.evidence_items:
        for need_id in item.need_ids:
            covering.setdefault(need_id, set()).add(item.candidate.candidate_id)
    return covering


def apply_cycle(
    state: EvidenceState,
    *,
    cycle_id: int,
    selected: tuple[SelectedEvidence, ...],
    conflicts: tuple[ConflictRecord, ...],
    cost: Cost,
    query: str,
    rejected_count: int,
) -> EvidenceState:
    """Apply one retrieval cycle's outcome to the state (without the history
    entry; update_state appends it). Pure: returns a new EvidenceState."""
    lead_items = {
        s.candidate.candidate_id
        for s in selected
        if any(rc == SelectionReason.COUNTEREVIDENCE_LEAD for rc in s.reason_codes)
    }

    new_items = state.evidence_items + tuple(
        EvidenceItem(
            candidate=s.candidate,
            cycle_id=cycle_id,
            retrieved_at=s.provenance.retrieved_at,
            need_ids=s.need_ids,
            reason_codes=tuple(rc.value for rc in s.reason_codes),
            novelty=s.novelty,
        )
        for s in selected
    )

    existing_keys = {
        frozenset((c.a_candidate_id, c.b_candidate_id, c.basis.value)) for c in state.conflicts
    }
    new_conflicts = list(state.conflicts)
    for record in conflicts:
        key = frozenset((record.a_candidate_id, record.b_candidate_id, record.basis.value))
        if key not in existing_keys:
            existing_keys.add(key)
            new_conflicts.append(record)

    needs = list(state.needs)
    for s in selected:
        if s.candidate.candidate_id in lead_items:
            continue
        for need_id in s.need_ids:
            for i, need in enumerate(needs):
                if need.need_id == need_id and need.status is NeedStatus.OPEN:
                    needs[i] = need.model_copy(update={"status": NeedStatus.COVERED})

    involved: set[str] = set()
    for record in new_conflicts:
        involved.add(record.a_candidate_id)
        involved.add(record.b_candidate_id)
    covering = covering_item_ids(EvidenceState(needs=tuple(needs), evidence_items=new_items))
    for i, need in enumerate(needs):
        if need.status is NeedStatus.COVERED and covering.get(need.need_id, set()) & involved:
            needs[i] = need.model_copy(update={"status": NeedStatus.CONTESTED})

    by_id = {n.need_id: n for n in needs}
    for i, need in enumerate(needs):
        if need.status in (NeedStatus.OPEN, NeedStatus.BLOCKED):
            reason = blocked_reason_for(need, by_id)
            target = NeedStatus.BLOCKED if reason is not None else NeedStatus.OPEN
            if need.status is not target:
                needs[i] = need.model_copy(update={"status": target})

    capacity = state.budget_state.ledger_capacity
    ledger = list(state.seen_content_hashes)
    for s in selected:
        h = s.candidate.content_hash
        if h not in ledger:
            if capacity is not None and len(ledger) >= capacity:
                continue
            ledger.append(h)

    budget_state = state.budget_state.model_copy(
        update={
            "rounds_used": state.budget_state.rounds_used + 1,
            "items_used": state.budget_state.items_used + cost.items,
            "chars_used": state.budget_state.chars_used + cost.chars,
        }
    )

    return EvidenceState(
        needs=tuple(needs),
        evidence_items=new_items,
        conflicts=tuple(new_conflicts),
        history=state.history,
        seen_content_hashes=tuple(ledger),
        budget=state.budget,
        budget_state=budget_state,
    )


def update_state(state: EvidenceState, bundle: RetrievalBundle) -> EvidenceState:
    """Public pure state transition: apply the bundle's outcome, then append
    this cycle's bounded history entry (content-free) with the stop state."""
    updated = apply_cycle(
        state,
        cycle_id=bundle.cycle_id,
        selected=bundle.selected_items,
        conflicts=bundle.attached_conflicts,
        cost=bundle.cost,
        query=bundle.query,
        rejected_count=len(bundle.rejected_candidates),
    )
    covered_ids = tuple(r.need_id for r in bundle.covered_needs)
    entry = RetrievalHistoryEntry(
        cycle_id=bundle.cycle_id,
        query=bundle.query,
        selected_candidate_ids=tuple(s.candidate.candidate_id for s in bundle.selected_items),
        covered_need_ids=covered_ids,
        rejected_count=len(bundle.rejected_candidates),
        cost_items=bundle.cost.items,
        cost_chars=bundle.cost.chars,
        stop_state=bundle.stop_decision.state,
    )
    return updated.model_copy(update={"history": updated.history.appended(entry)})


def stop_summary_fields(
    state: EvidenceState,
) -> tuple[tuple[str, ...], tuple[BlockedEntry, ...], tuple[str, ...]]:
    """Contested ids / blocked summary / remaining ids for a stop decision."""
    required = required_needs(state)
    contested = tuple(n.need_id for n in required if n.status is NeedStatus.CONTESTED)
    by_id = needs_by_id(state)
    blocked = tuple(
        BlockedEntry(
            need_id=n.need_id,
            blocked_reason=blocked_reason_for(n, by_id),
            blocked_by=n.blocked_by,
        )
        for n in required
        if n.status is NeedStatus.BLOCKED
    )
    remaining = tuple(
        n.need_id for n in required if n.status in (NeedStatus.OPEN, NeedStatus.BLOCKED)
    )
    return contested, blocked, remaining


def availability_of(classification: AccessClassification) -> ConflictAvailability:
    return (
        ConflictAvailability.AVAILABLE
        if classification is AccessClassification.PUBLIC
        else ConflictAvailability.WITHHELD
    )
