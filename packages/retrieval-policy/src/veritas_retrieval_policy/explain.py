"""Reason-code rendering. Prose is a rendering of structured codes and is
NEVER authoritative (In08)."""

from __future__ import annotations

from .contracts import RetrievalBundle, StopDecision


def render_stop_decision(stop: StopDecision) -> str:
    parts = [f"STOP={stop.state.value}"]
    if stop.contested_need_ids:
        parts.append("contested=" + ",".join(stop.contested_need_ids))
    for entry in stop.blocked_summary:
        parts.append(f"blocked[{entry.need_id}]={entry.blocked_reason.value}")
    if stop.remaining_need_ids:
        parts.append("remaining=" + ",".join(stop.remaining_need_ids))
    return " ".join(parts)


def render_bundle(bundle: RetrievalBundle) -> list[str]:
    lines: list[str] = []
    for item in bundle.selected_items:
        codes = ",".join(rc.value for rc in item.reason_codes) or "-"
        lines.append(
            f"SELECT {item.candidate.candidate_id} needs={','.join(item.need_ids) or '-'} reasons={codes}"
        )
    for record in bundle.attached_conflicts:
        lines.append(
            f"CONFLICT {record.a_candidate_id}<->{record.b_candidate_id} "
            f"basis={record.basis.value} availability={record.availability.value}"
        )
    for rejection in bundle.rejected_candidates:
        codes = ",".join(rc.value for rc in rejection.reason_codes)
        lines.append(f"REJECT {rejection.candidate_id} reasons={codes}")
    lines.append(render_stop_decision(bundle.stop_decision))
    return lines
