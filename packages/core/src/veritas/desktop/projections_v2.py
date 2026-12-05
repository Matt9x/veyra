"""v2 projection builders -- Core-owned semantics consumed by the UI (WP-19).

Governance: ADR-0028 decisions 2, 5, 6 and 7; upgrade plan §4.4 / §8.1.

This module is the ONE place where Core-side facts become v2 projections.
The UI has no second state source: it draws what a projection says, and a
projection is built here, from Core's own records, carrying

    schema_version / source_event_id / freshness

on every projection (§4.4). ``source_event_id`` deserves one honest note:
Core's current ``status()``/``history()`` product surface does not yet carry
a stream event id per record, so a task/review projection built from one of
those records derives a stable content identity of the EXACT fact it was
built from, prefixed ``fact:`` -- distinguishable from a real stream event
id, which is what timeline projections carry (the tip event's own
``event_id``). When Core gains the §4.4 ``status_v2`` surface with a real
event id, the builder's ``source_event_id`` parameter accepts it unchanged.

The desktop still computes no state of its own: everything here transforms
facts Core already reported. No IO happens in this module -- the callers
hand in the dicts; the module never reads or writes anything.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone

from ..contracts import (
    DEFAULT_PROJECTION_TTL_S,
    PROJECTION_SCHEMA_VERSION_V2,
    FreshnessLevel,
    ProjectionFreshness,
    ReviewInlineComment,
    ReviewProjection,
    TaskProjectionV2,
    TimelineProjection,
)
from .timeline import fold_stream

__all__ = [
    "COMPOSER_INPUT_KINDS",
    "CONFIRMATION_CLASS_ACTIONS",
    "DEFAULT_PROJECTION_TTL_S",
    "PROJECTION_SCHEMA_VERSION_V2",
    "COMPOSER_OPERATIONS",
    "ConfirmationGuard",
    "ComposerRoute",
    "build_history_projections",
    "build_review_projection",
    "build_task_projection",
    "build_timeline_projection",
    "composer_route",
    "freshness_label",
    "guard_confirmation",
    "projection_is_stale",
]


def _utc_iso(now_s: float) -> str:
    return datetime.fromtimestamp(now_s, tz=timezone.utc).isoformat()


def _freshness(now_s: float, ttl_s: int) -> ProjectionFreshness:
    return ProjectionFreshness(captured_at=_utc_iso(now_s), ttl_s=ttl_s)


def _fact_identity(source: dict) -> str:
    """A stable identity for the EXACT Core fact a projection was built from.

    See the module docstring: until Core's status/history surface carries a
    stream event id per record, this content digest is the honest stand-in.
    """
    canonical = json.dumps(source, sort_keys=True, separators=(",", ":"), default=str)
    return "fact:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]


# ---------------------------------------------------------------------------
# task / history projections
# ---------------------------------------------------------------------------


def build_task_projection(
    source: dict,
    *,
    now_s: float,
    ttl_s: int = DEFAULT_PROJECTION_TTL_S,
    source_event_id: str | None = None,
) -> TaskProjectionV2:
    """Project ONE Core task record (``status()``/``history()`` entry) to v2.

    ``state`` is Core's human state verbatim. Nothing is inferred, defaulted
    into existence, or re-spelled: the projection adds only the §4.4 envelope
    (schema_version / source_event_id / freshness) around what Core said.
    """
    task_id = str(source.get("task_id") or "")
    if not task_id:
        raise ValueError("a task projection needs Core's own task_id")
    return TaskProjectionV2(
        source_event_id=source_event_id or _fact_identity(source),
        freshness=_freshness(now_s, ttl_s),
        task_id=task_id,
        state=str(source.get("state") or ""),
        request=str(source.get("request") or ""),
        summary=str(source.get("summary") or ""),
        files_changed=[str(path) for path in (source.get("files_changed") or [])],
    )


def build_history_projections(
    entries: list[dict],
    *,
    now_s: float,
    ttl_s: int = DEFAULT_PROJECTION_TTL_S,
    source_event_ids: dict[str, str] | None = None,
) -> list[TaskProjectionV2]:
    """Project Core's ``history()`` records, in Core's own order."""
    identities = source_event_ids or {}
    return [
        build_task_projection(
            entry,
            now_s=now_s,
            ttl_s=ttl_s,
            source_event_id=identities.get(str(entry.get("task_id") or "")),
        )
        for entry in entries
    ]


# ---------------------------------------------------------------------------
# timeline projection
# ---------------------------------------------------------------------------


def build_timeline_projection(
    events: list[dict],
    *,
    now_s: float,
    ttl_s: int = DEFAULT_PROJECTION_TTL_S,
    task_id: str | None = None,
    run_id: str | None = None,
    source_event_id: str | None = None,
) -> TimelineProjection:
    """Project one typed event stream to a foldable, complete timeline.

    The folding itself is :mod:`veritas.desktop.timeline` semantics
    (ADR-0028 decision 5): audit-class events are never dropped or reordered.
    ``source_event_id`` is the TIP event of the stream -- the id a §4.4
    incremental subscriber would resume from -- unless the caller supplies
    one explicitly.
    """
    rows, accounting = fold_stream(events)
    tip = source_event_id or (str(events[-1].get("event_id")) if events else "")
    return TimelineProjection(
        source_event_id=tip,
        freshness=_freshness(now_s, ttl_s),
        task_id=task_id,
        run_id=run_id,
        rows=rows,
        event_count=accounting["event_count"],
        audit_event_count=accounting["audit_event_count"],
        folded_event_count=accounting["folded_event_count"],
    )


# ---------------------------------------------------------------------------
# review projection
# ---------------------------------------------------------------------------


def build_review_projection(
    *,
    task_id: str,
    now_s: float,
    ttl_s: int = DEFAULT_PROJECTION_TTL_S,
    ownership=None,
    verification: dict | None = None,
    inline_comments: list[ReviewInlineComment] | tuple[ReviewInlineComment, ...] = (),
    source_event_id: str | None = None,
) -> ReviewProjection:
    """Project one review: Core's verifier re-run + Core's ownership classes.

    ``ownership`` is the object (or ``to_json`` dict) of Core's existing
    read-only diff path -- the classification, carried through untouched.
    ``verification`` is the payload of the existing Core verifier re-run; its
    conclusion is carried verbatim and never promoted to anything.

    Building a review performs no write of any kind: a review NEVER touches
    the worktree (ADR-0028 decision 4).
    """
    if ownership is None:
        owned: dict[str, list[str]] = {"user_changes": [], "veritas_changes": [], "conflicts": [], "reverted": []}
    elif isinstance(ownership, dict):
        owned = {key: [str(path) for path in (ownership.get(key) or [])] for key in
                 ("user_changes", "veritas_changes", "conflicts", "reverted")}
    else:
        owned = {
            "user_changes": [str(path) for path in (getattr(ownership, "user_changes", None) or [])],
            "veritas_changes": [str(path) for path in (getattr(ownership, "veritas_changes", None) or [])],
            "conflicts": [str(path) for path in (getattr(ownership, "conflicts", None) or [])],
            "reverted": [str(path) for path in (getattr(ownership, "reverted", None) or [])],
        }
    source: dict = {"review": task_id, "ownership": owned, "verification": verification or {}}
    return ReviewProjection(
        source_event_id=source_event_id or _fact_identity(source),
        freshness=_freshness(now_s, ttl_s),
        task_id=task_id,
        verification_conclusion=(
            str(verification.get("conclusion")) if verification and verification.get("conclusion") else None
        ),
        verification_human=(
            str(verification.get("human")) if verification and verification.get("human") else None
        ),
        veritas_changes=owned["veritas_changes"],
        user_changes=owned["user_changes"],
        conflicts=owned["conflicts"],
        reverted=owned["reverted"],
        inline_comments=list(inline_comments),
    )


# ---------------------------------------------------------------------------
# freshness presentation + the stale confirmation gate (ADR-0028 decision 7)
# ---------------------------------------------------------------------------


def projection_is_stale(projection, *, now_s: float) -> bool:
    """Whether a projection's capture has outlived its display TTL."""
    return projection.freshness.state_at(now_s) is FreshnessLevel.STALE


def freshness_label(projection, *, now_s: float) -> str:
    """The one-line freshness marking a UI renders for a projection."""
    level = projection.freshness.state_at(now_s)
    return f"freshness: {level.value} (captured {projection.freshness.captured_at}, ttl {projection.freshness.ttl_s}s)"


@dataclass(frozen=True)
class ConfirmationGuard:
    """The verdict on one confirmation-class click over one projection."""

    action: str
    allowed: bool
    stale: bool
    reason: str


# The confirmation-class clicks of this desktop: an approve/rollback-class
# action, i.e. exactly the clicks ADR-0028 decision 7 refuses to honour from
# a stale view. Core keeps its own final validation in every case.
CONFIRMATION_CLASS_ACTIONS = ("rollback",)


def guard_confirmation(projection, action: str, *, now_s: float) -> ConfirmationGuard:
    """The stale-cache fail-closed gate for confirmation-class clicks.

    A click that acts on a STALE projection is refused HERE -- it must not
    take effect, so it is not even handed to Core with a stale scope as its
    pretext. A click on a FRESH projection passes; Core then re-validates the
    action against its own records regardless (the second, authoritative
    check this gate can never replace).
    """
    if action not in CONFIRMATION_CLASS_ACTIONS:
        raise ValueError(f"{action!r} is not a confirmation-class action")
    stale = projection_is_stale(projection, now_s=now_s)
    if stale:
        return ConfirmationGuard(
            action=action,
            allowed=False,
            stale=True,
            reason=(
                "projection is STALE - refresh before confirming: a confirmation click on a stale view "
                "must not take effect, and Core re-validates every confirmation against its own records"
            ),
        )
    return ConfirmationGuard(
        action=action,
        allowed=True,
        stale=False,
        reason="projection is fresh; Core still re-validates the action against its own records",
    )


# ---------------------------------------------------------------------------
# composer input routing (ADR-0028 decision 6)
# ---------------------------------------------------------------------------

# The six composer input kinds. The SWITCH is input ROUTING, not new
# semantics: every kind maps onto an EXISTING Core product operation reached
# through the existing facade layering. The desktop adds no Core write entry.
COMPOSER_INPUT_KINDS = ("message", "answer", "steer", "pause", "stop", "review")

# kind -> the Core product operation beneath it. ``stop`` maps to Core's
# pause: the graceful stop IS the pause request honoured at the next safe
# boundary (the shell never kills a running segment), sent with a stop
# reason. ``review`` maps to Core's explicit verifier re-run. ``steer`` is
# reached through the facade's existing Core delegation (a private pass-through,
# because the FROZEN v0.1 public contract does not carry it).
COMPOSER_OPERATIONS = {
    "message": "run_task",
    "answer": "answer",
    "steer": "steer",
    "pause": "pause",
    "stop": "pause",
    "review": "verify",
}


@dataclass(frozen=True)
class ComposerRoute:
    """Where one composer input goes, and whether it may go there now."""

    kind: str
    facade_operation: str
    allowed: bool
    refusal: str = ""


def composer_route(
    kind: str,
    *,
    has_workspace: bool = False,
    has_task: bool = False,
    has_open_question: bool = False,
) -> ComposerRoute:
    """Route one composer input kind under the current task state.

    Exclusivity rules (ADR-0023) are INPUT rules here and AUTHORITY rules in
    Core: an answer goes ONLY through the answer channel -- with no open
    question there is nothing the answer channel could close, so the input is
    refused instead of being silently rerouted to another channel; a steer
    and a resume are refused while a question is open (Core raises; the
    composer does not offer the bait).
    """
    if kind not in COMPOSER_INPUT_KINDS:
        raise ValueError(f"unknown composer input kind: {kind!r}")
    operation = COMPOSER_OPERATIONS[kind]

    def refused(why: str) -> ComposerRoute:
        return ComposerRoute(kind=kind, facade_operation=operation, allowed=False, refusal=why)

    if kind == "message":
        if not has_workspace:
            return refused("choose a workspace first - there is nowhere for a new task to run")
        return ComposerRoute(kind=kind, facade_operation=operation, allowed=True)
    if kind == "answer":
        if not has_open_question:
            return refused(
                "no open question to answer - an answer goes only through the answer channel "
                "and cannot stand in for a message or a steer (ADR-0023)"
            )
        return ComposerRoute(kind=kind, facade_operation=operation, allowed=True)
    if kind == "steer":
        if not has_task:
            return refused("no task to steer - steering rewrites the goal of an existing task")
        if has_open_question:
            return refused(
                "a question is open - Core refuses a steer while it waits for your answer (ADR-0023); "
                "answer the question first"
            )
        return ComposerRoute(kind=kind, facade_operation=operation, allowed=True)
    # pause / stop / review act on an existing task
    if not has_task:
        return refused(f"no task to {kind}")
    return ComposerRoute(kind=kind, facade_operation=operation, allowed=True)
