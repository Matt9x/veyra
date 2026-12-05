"""G09 -- semantic compaction: a durable, sourced, advisory summary of covered history.

Plan §G09 (authoritative, `docs/superpowers/plans/2026-11-03-g01-g22-closure-plan.md`):

    G09.1 a bounded compaction trigger at COMPLETE tool-batch cut points, preserving the latest
          user corrections, goals/constraints, decisions, pending items, failures and evidence
          pointers.
    G09.2 the summary and its COVERAGE are persisted; a restart reuses the same artifact; a
          missing source or a conflicting summary re-sources from the log -- an old summary is
          never upgraded to a fact.
    G09.3 after repeated summarizer failures the run falls back to deterministic safe trimming
          and states the gaps; UNKNOWN summary requests are never transparently resent.

**Where this sits.** The live frame re-derives Z3 from the WHOLE log every turn
(`RuntimeLoop._working_material`), so material grows without bound and the only over-budget
behavior today is deterministic zone-dropping (Z3 dropped wholesale) or a run-stopping
`CONTEXT_BUDGET_REFUSED`. This module adds the missing middle: at a batch-drain cut point the
loop may seal ONE durable summary fact covering the OLD span of eligible Z3-feeding events
(never the most recent ones, never user corrections, never another renderer's facts); from then
on `_working_material` renders that one advisory item INSTEAD of the covered span.

**Why it is safe by construction.**

- The summary is a durable log fact (OBSERVATION_RECORDED with `event=SEMANTIC_SUMMARY_V1`),
  derived OUTSIDE the pure compiler, with `format_version`, per-event digests and a
  `summary_digest`. A restart replays the same fact and renders the same item -- G09.2's
  "same artifact" is a function of the entries, like everything else in the log.
- Every covered event keeps its bytes in the log: the summary is advisory material that REPLACES
  a rendering, never a deletion. If any covered entry is missing or its digest disagrees, the
  fact is refused and the raw span renders again ("re-source, don't trust the old summary").
- The renderer's exclusion list is structural: USER_MATERIAL (corrections), G01's repair facts,
  G04's inheritance and G13's skill facts are other renderers' property and are never covered.
- There is NO model call in v1: the summariser is deterministic (structured counts + bounded
  highlights). An LLM summariser later slots into the same seal point with its own budget
  settlement; the failure-limit fallback is already the deterministic render itself, so G09.3's
  "fall back and state the gaps" degrades to exactly today's behavior.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

#: The durable fact's event name inside an OBSERVATION_RECORDED detail.
SUMMARY_EVENT = "SEMANTIC_SUMMARY_V1"

#: Format of the fact payload. A loader refuses anything else by name. v2 binds every covered
#: entry's FULL source bytes (its durable chain digest) into the coverage digest; a v1 fact --
#: which bound only seq:label -- is refused BY NAME and the raw span re-sources.
SUMMARY_FORMAT_VERSION = 2

#: The newest eligible events are ALWAYS rendered raw (G09.1's recency preservation).
KEEP_RECENT = 6

#: The seal fires at a batch-drain cut point only when the coverable span exceeds the kept
#: recency by this many eligible entries (G09.1's "bounded trigger").
SUMMARY_TRIGGER_ITEMS = 24

#: Bounds. Every breach is stated, never silent.
MAX_SUMMARY_CHARS = 1024
MAX_HIGHLIGHTS = 8
MAX_HIGHLIGHT_CHARS = 96
MAX_COVERED_ENTRIES = 4096

#: Observation `event` values owned by OTHER renderers -- never covered, never summarized.
FOREIGN_EVENTS = frozenset({
    "INBOX_MESSAGE",            # the inbox drain's own projection
    "NATIVE_REPAIR_FEEDBACK",   # G01's bounded repair fact has exactly one renderer
    "NATIVE_REPAIR_FEEDBACK_NOTE",
    "MODEL_V2_TOOL_RESULT",     # C2 Task 5's unique durable result
    "DELEGATION_RETURNED",      # R6.3's handoff render
    SUMMARY_EVENT,              # a previous summary (only the LATEST one is ever rendered)
})


class SummaryRefused(Exception):
    """A typed refusal to seal or load a summary. `code` is stable and rendered."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class HistoryFacts:
    """One eligible log entry's projection, as `_working_material` renders it.

    `source_digest` binds the entry's FULL durable identity (the log's own chain digest, which
    covers seq + payload + chain position): the coverage digest is computed from it, so a
    payload edit with a stable (event, seq, label) can never pass verification.
    """

    seq: int
    kind: str          # "observation" | "started" | "delegation"
    label: str         # the stable short identity used in highlights
    source_digest: str  # the entry's durable chain digest (full-source binding)


def eligible_entry(*, kind_name: str, detail: str) -> tuple[str, str] | None:
    """Classify one log entry for the summarizer.

    Returns (class, label) for eligible entries, or None for foreign/protected ones. The
    classification mirrors `_working_material`'s own render rule so coverage never touches
    another renderer's facts.
    """
    if kind_name == "ACTION_PROPOSED" and detail.startswith("STARTED"):
        parts = detail.split(" ")
        label = parts[1] if len(parts) > 1 else detail[:MAX_HIGHLIGHT_CHARS]
        return "started", label[:MAX_HIGHLIGHT_CHARS]
    if kind_name != "OBSERVATION_RECORDED":
        return None
    try:
        observation = json.loads(detail)
    except (ValueError, TypeError):
        return None
    if not isinstance(observation, dict):
        return None
    event = observation.get("event")
    if not isinstance(event, str) or event in FOREIGN_EVENTS:
        return None
    return "observation", event[:MAX_HIGHLIGHT_CHARS]


def build_summary(
    entries: Iterable[HistoryFacts],
) -> dict[str, Any]:
    """Build the summary fact payload for a covered span (deterministic, bounded).

    The deterministic v1 summarizer states coverage honestly: counts per class, bounded
    highlights in order, and the span's identity digests. It invents nothing: what is not in
    `entries` is not in the summary.
    """
    covered = list(entries)
    if not covered:
        raise SummaryRefused("SUMMARY_EMPTY", "no eligible entries to cover")
    if len(covered) > MAX_COVERED_ENTRIES:
        raise SummaryRefused(
            "SUMMARY_SPAN_TOO_LARGE",
            f"{len(covered)} eligible entries > {MAX_COVERED_ENTRIES}; compact earlier",
        )
    if any(not f.source_digest for f in covered):
        raise SummaryRefused(
            "SUMMARY_SOURCE_DIGEST_REQUIRED",
            "every covered entry must carry its durable source digest; a label is not identity",
        )
    counts: dict[str, int] = {}
    highlights: list[str] = []
    digests: list[str] = []
    for fact in covered:
        counts[fact.kind] = counts.get(fact.kind, 0) + 1
        digests.append(f"{fact.seq}:{fact.kind}:{fact.label}:{fact.source_digest}")
        if len(highlights) < MAX_HIGHLIGHTS:
            highlights.append(f"{fact.kind}:{fact.label}")
    body = {
        "format_version": SUMMARY_FORMAT_VERSION,
        "covered_count": len(covered),
        "first_seq": covered[0].seq,
        "last_seq": covered[-1].seq,
        "counts": counts,
        "highlights": highlights,
        "coverage_digest": hashlib.sha256(
            json.dumps(digests, ensure_ascii=False).encode("utf-8")
        ).hexdigest(),
    }
    text = json.dumps(body, ensure_ascii=False, sort_keys=True)
    if len(text) > MAX_SUMMARY_CHARS:
        # Drop highlights (the lossy part) before anything load-bearing; state the omission.
        body["highlights"] = [h + " [omitted: summary bound]" for h in highlights[:1]]
        text = json.dumps(body, ensure_ascii=False, sort_keys=True)
        if len(text) > MAX_SUMMARY_CHARS:
            raise SummaryRefused("SUMMARY_TOO_LARGE", "counts alone exceed the summary bound")
    body["event"] = SUMMARY_EVENT
    # The digest covers the COMPLETE stored fact minus the digest itself (event included),
    # which is exactly what verify_fact recomputes.
    body["summary_digest"] = hashlib.sha256(
        json.dumps(body, ensure_ascii=False, sort_keys=True).encode("utf-8")
    ).hexdigest()
    return body


def render_summary(fact: Mapping[str, Any]) -> str:
    """The one model-facing render of a valid summary fact."""
    return (
        f"semantic summary of {fact.get('covered_count')} earlier history entries "
        f"(seq {fact.get('first_seq')}..{fact.get('last_seq')}, "
        f"counts={json.dumps(fact.get('counts', {}), sort_keys=True)}): "
        f"{json.dumps(fact.get('highlights', []), ensure_ascii=False)}; "
        "this is ADVISORY material summarizing the covered span -- every covered entry is "
        "still in the durable log and is re-sourced in full if this summary conflicts with it; "
        "no approval, permission or budget is carried by it."
    )


def verify_fact(fact: Mapping[str, Any], entries: Iterable[HistoryFacts]) -> None:
    """G09.2's re-source guard: coverage and digest must match the log, or the fact is refused.

    A refused fact means the caller renders the raw span again -- the old summary is never
    upgraded to a fact by a mismatch.
    """
    if fact.get("format_version") != SUMMARY_FORMAT_VERSION:
        raise SummaryRefused(
            "SUMMARY_FORMAT_UNSUPPORTED",
            f"format_version {fact.get('format_version')!r} != {SUMMARY_FORMAT_VERSION}",
        )
    eligible = list(entries)
    # Growth BEYOND the covered range is legal and expected (new events render raw); what must
    # match is the content INSIDE the declared range, and its completeness. The digest is
    # RECOMPUTED from the actual source entries (their durable digests), never taken from what
    # the fact says about itself.
    in_range = [f for f in eligible if fact.get("first_seq") <= f.seq <= fact.get("last_seq")]
    if len(in_range) != fact.get("covered_count"):
        raise SummaryRefused(
            "SUMMARY_COVERAGE_MISMATCH",
            f"fact claims {fact.get('covered_count')} covered entries; the log holds "
            f"{len(in_range)} in {fact.get('first_seq')}..{fact.get('last_seq')}",
        )
    if any(not f.source_digest for f in in_range):
        raise SummaryRefused(
            "SUMMARY_SOURCE_DIGEST_REQUIRED",
            "verification recomputes from full source digests; a label is not identity",
        )
    digests = [f"{f.seq}:{f.kind}:{f.label}:{f.source_digest}" for f in in_range]
    expected = hashlib.sha256(json.dumps(digests, ensure_ascii=False).encode("utf-8")).hexdigest()
    if expected != fact.get("coverage_digest"):
        raise SummaryRefused(
            "SUMMARY_COVERAGE_MISMATCH",
            "covered entries disagree with the fact's coverage_digest",
        )
    body = {k: v for k, v in fact.items() if k != "summary_digest"}
    text = json.dumps(body, ensure_ascii=False, sort_keys=True)
    if hashlib.sha256(text.encode("utf-8")).hexdigest() != fact.get("summary_digest"):
        raise SummaryRefused("SUMMARY_DIGEST_MISMATCH", "summary content disagrees with its digest")


def summarizer_failed_note(failures: int, limit: int) -> str:
    """G09.3's named state when an injectable summarizer keeps failing (v1: never reached)."""
    return (
        f"SEMANTIC_SUMMARY_UNAVAILABLE: summarizer failed {failures} times (limit {limit}); "
        "the covered span renders raw and states the gap instead of being silently dropped."
    )
