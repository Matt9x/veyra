"""Timeline folding -- PROJECTION semantics, not a UI preference (WP-19).

Governance: ADR-0028 decision 5. The folding lives here, in the projection
layer, and is tested here; the window only renders the rows it is handed.
That placement is what makes the audit guarantee testable at all: if the
folding lived in a widget, "nothing was dropped" would be a belief about a
pixel instead of a property of a type.

What may fold -- the honest answer for the events v1 contract
-------------------------------------------------------------
The 21-kind contract (``veritas.events``) deliberately does NOT persist
``MODEL_DELTA`` events: partial token deltas were never written to the store
(W5-G4), so there is no delta kind to fold. The upgrade plan's rule ("only
high-frequency MODEL_DELTA-class events may fold") is applied to what the
stream ACTUALLY contains: the model-traffic bookends

    MODEL_REQUEST_STARTED / MODEL_RESPONSE_ASSEMBLED

are the only pair that recurs once (or more, with retries) per model request
-- the highest-frequency repetition the durable stream has -- and their
payloads carry only indexes and digests, never an authorization, an outcome,
a settlement, a question, an answer or a verification fact. They fold into
one ``MODEL_TURN`` row per contiguous run.

Everything else is AUDIT-CLASS and never folds: state transitions
(TASK_CREATED, CHECKPOINT_SAVED, RUN_TERMINAL), lease events, decision
validation, tool intent / authorization / approval / execution / settlement,
questions and answers, the verifier pair, and experience records. For those
the UI shows exactly what the stream has: zero loss, zero reorder.

What folding means here
-----------------------
A fold run is a MAXIMAL CONTIGUOUS run of foldable-kind events of at least
``MIN_FOLD_RUN_EVENTS`` (two full request/response pairs). Shorter runs stay
unfolded: a lone model turn is low-frequency by definition and is rendered
as the event rows it is. A folded row keeps every folded ``event_id`` in
stream order plus per-kind counts, so the fold compresses payloads without
ever hiding an identity or a position.

Ordering guarantee (by construction): the stream is scanned once, in order;
rows are emitted as they are encountered; a fold group occupies the position
of its first event. An unknown kind raises -- a stream that violates its own
vocabulary is never silently rendered as if it had not.
"""

from __future__ import annotations

from ..contracts import TimelineEventRow, TimelineFoldedRow
from ..events import EventKind, resolve_kind

# The ONE fold class in the events v1 contract, and the kinds it covers.
# Documented, frozen, and tested: adding a kind here is a projection-semantics
# change (ADR-0028), not a presentation tweak.
FOLD_CLASS_MODEL_TURN = "MODEL_TURN"

FOLD_CLASSES: dict[str, frozenset[EventKind]] = {
    FOLD_CLASS_MODEL_TURN: frozenset(
        {EventKind.MODEL_REQUEST_STARTED, EventKind.MODEL_RESPONSE_ASSEMBLED}
    )
}

FOLDABLE_EVENT_KINDS: frozenset[EventKind] = frozenset().union(*FOLD_CLASSES.values())

# Every other kind in the contract. The ADR names the families that must never
# be dropped or reordered; this set is simply "everything that is not
# foldable", so a future kind lands on the safe side by default.
AUDIT_EVENT_KINDS: frozenset[EventKind] = frozenset(EventKind) - FOLDABLE_EVENT_KINDS

# A run shorter than this is not high frequency: two full request/response
# pairs. Below the threshold the events pass through as themselves.
MIN_FOLD_RUN_EVENTS = 4


def fold_class_of(kind: str | EventKind) -> str | None:
    """The fold class a kind belongs to, or None when it is audit-class."""
    resolved = resolve_kind(kind)
    for name, kinds in FOLD_CLASSES.items():
        if resolved in kinds:
            return name
    return None


def _event_row(event: dict) -> TimelineEventRow:
    """The verbatim event row. Nothing is summarised, nothing is inferred."""
    return TimelineEventRow(
        event_id=str(event.get("event_id") or ""),
        kind=str(event.get("kind") or ""),
        sequence=event.get("sequence"),
        occurred_at=str(event.get("occurred_at") or ""),
        correlation_id=str(event.get("correlation_id") or ""),
        task_id=event.get("task_id"),
        run_id=event.get("run_id"),
        payload=dict(event.get("payload") or {}),
    )


def _folded_row(fold_class: str, run: list[dict]) -> TimelineFoldedRow:
    """Aggregate one fold run, keeping every identity and the order."""
    kind_counts: dict[str, int] = {}
    request_indexes: list[int] = []
    for event in run:
        kind_value = str(event.get("kind") or "")
        kind_counts[kind_value] = kind_counts.get(kind_value, 0) + 1
        payload = event.get("payload") or {}
        index = payload.get("request_index")
        if isinstance(index, int) and index not in request_indexes:
            request_indexes.append(index)
    sequences = [event.get("sequence") for event in run if isinstance(event.get("sequence"), int)]
    return TimelineFoldedRow(
        fold_class=fold_class,
        count=len(run),
        kind_counts=kind_counts,
        event_ids=[str(event.get("event_id") or "") for event in run],
        first_event_id=str(run[0].get("event_id") or ""),
        last_event_id=str(run[-1].get("event_id") or ""),
        first_occurred_at=str(run[0].get("occurred_at") or ""),
        last_occurred_at=str(run[-1].get("occurred_at") or ""),
        first_sequence=sequences[0] if sequences else None,
        last_sequence=sequences[-1] if sequences else None,
        request_indexes=sorted(request_indexes),
    )


def fold_stream(events: list[dict]) -> tuple[list[TimelineEventRow | TimelineFoldedRow], dict[str, int]]:
    """Fold one ordered typed-event stream into timeline rows.

    Returns ``(rows, accounting)``. ``accounting`` carries ``event_count``,
    ``audit_event_count`` and ``folded_event_count``; the
    :class:`~veritas.contracts.TimelineProjection` validator enforces the
    identity ``event_count == audit_event_count + folded_event_count`` at
    construction, so a builder bug is a loud failure, not a quiet loss.
    """
    rows: list[TimelineEventRow | TimelineFoldedRow] = []
    run: list[dict] = []
    run_class: str | None = None

    def flush() -> None:
        nonlocal run, run_class
        if not run:
            return
        if run_class is not None and len(run) >= MIN_FOLD_RUN_EVENTS:
            rows.append(_folded_row(run_class, run))
        else:
            rows.extend(_event_row(event) for event in run)
        run = []
        run_class = None

    for event in events:
        # resolve_kind raises UnknownEventKind for a kind outside the frozen
        # vocabulary: an unreadable stream must fail loudly, never fold away.
        kind = resolve_kind(event.get("kind") or "")
        fold_class = fold_class_of(kind)
        if fold_class is None:
            flush()
            rows.append(_event_row(event))
            continue
        if fold_class != run_class:
            flush()
            run_class = fold_class
        run.append(event)
    flush()

    audit_rows = [row for row in rows if row.row == "event"]
    folded_events = sum(len(row.event_ids) for row in rows if row.row == "folded")
    accounting = {
        "event_count": len(events),
        "audit_event_count": len(audit_rows),
        "folded_event_count": folded_events,
    }
    return rows, accounting
