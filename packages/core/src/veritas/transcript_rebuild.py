"""Transcript rebuild (WP-08a).

The claim this module exists to make true
-----------------------------------------
The complete transcript is permanent in the store, and the model's context is a
PROJECTION of it -- never the other way round. A summary is therefore not a smaller
copy of the conversation that has to be kept safe; it is a REFERENCE to a range of
events that can be rebuilt at any time, identified by three things and nothing else:

    covered_event_range + source_hash + summarizer_version

Delete every summary cache and the fragment comes back identical, because the
summary never carried the content in the first place.

The one rule that matters
-------------------------
"摘要使用 lease/generation，迟到摘要不得覆盖更新后的事件范围." A summary computed
against generation N and range R is a statement about the transcript AS IT WAS at
that range. If the ledger has already moved past R for that generation -- because a
later segment appended events -- then accepting the late summary would overwrite the
updated range with an older one, and the projection would quietly describe a
conversation that no longer exists. So the ledger refuses it, and the refusal carries
both ranges.

Pure logic
----------
The transcript comes in as the store's own ``typed_events()`` shape (sequence, kind,
payload). Rebuilding is deterministic: the same events in the same range produce the
same lines and the same ``source_hash``, which is what makes "rebuild and compare" a
test rather than a hope.
"""

from __future__ import annotations

import hashlib
import json
import time
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Mapping

from pydantic import ConfigDict, StrictInt, StrictStr

from .contracts import StrictModel

TRANSCRIPT_SCHEMA_VERSION = "v1"
SOURCE_HASH_DOMAIN = b"veritas.transcript.v1\x00"
PAYLOAD_HASH_DOMAIN = b"veritas.transcript-line.v1\x00"


class TranscriptError(RuntimeError):
    """A rebuild that cannot be done honestly."""


class StaleSummary(TranscriptError):
    """A late summary for a range the ledger has already moved past."""

    code = "STALE_SUMMARY"


class RangeNotContiguous(TranscriptError):
    """The requested range is not a contiguous run of the transcript's sequences.

    The transcript is append-only, so a gap means the caller asked for events that
    are not there -- and a fragment built over a gap would silently claim to cover
    events it never saw.
    """

    code = "RANGE_NOT_CONTIGUOUS"


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def line_digest(payload: Mapping[str, Any]) -> str:
    """The stable identity of one event's payload. Domain-separated."""
    return hashlib.sha256(PAYLOAD_HASH_DOMAIN + _canonical(payload).encode("utf-8")).hexdigest()[:16]


def source_hash(events: Iterable[Mapping[str, Any]]) -> str:
    """The identity of a covered range: sequences, kinds and payloads, in order."""
    material = [
        [int(event["sequence"]), str(event["kind"]), line_digest(event.get("payload") or {})]
        for event in events
    ]
    return hashlib.sha256(SOURCE_HASH_DOMAIN + _canonical(material).encode("utf-8")).hexdigest()


def _iso(seconds: float) -> str:
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat(timespec="milliseconds")


def _line(event: Mapping[str, Any]) -> str:
    """One transcript line. Deterministic by construction, never model-authored."""
    payload = event.get("payload") or {}
    detail = ""
    for key in ("tool", "question_id", "decision_kind", "checkpoint_id", "report_ref"):
        if key in payload:
            detail = f"{key}={payload[key]}"
            break
    suffix = f" {detail}" if detail else ""
    return f"[{int(event['sequence'])}] {event['kind']}{suffix} ({line_digest(payload)})"


def rebuild(
    events: Iterable[Mapping[str, Any]],
    *,
    start: int,
    end: int,
    summarizer_version: str | None = None,
    clock: Callable[[], float] | None = None,
) -> "ContextFragment":
    """Rebuild the context fragment covering ``[start, end]`` of the transcript.

    Reads the transcript and nothing else, which is why a cleared summary cache
    cannot make a rebuild worse: the summary was never the source.
    """
    ordered = sorted((dict(event) for event in events), key=lambda event: int(event["sequence"]))
    in_range = [event for event in ordered if start <= int(event["sequence"]) <= end]
    if len(in_range) != (end - start + 1):
        found = [int(event["sequence"]) for event in in_range]
        missing = sorted(set(range(start, end + 1)) - set(found))
        raise RangeNotContiguous(
            f"range [{start}, {end}] is not contiguous in this transcript "
            f"({len(in_range)} of {end - start + 1} events present; missing {missing[:8]})"
        )
    if not in_range:
        raise TranscriptError("an empty range rebuilds nothing; ask for a real range")
    return ContextFragment(
        covered_start=start,
        covered_end=end,
        source_hash=source_hash(in_range),
        lines=[_line(event) for event in in_range],
        summarizer_version=summarizer_version or TRANSCRIPT_SCHEMA_VERSION,
        rebuilt_at=_iso((clock or time.time)()),
    )


class ContextFragment(StrictModel):
    """The projection. Lines are rebuilt, hashes are verified, nothing is cached."""

    model_config = ConfigDict(extra="forbid")

    schema_version: StrictStr = TRANSCRIPT_SCHEMA_VERSION
    covered_start: StrictInt
    covered_end: StrictInt
    source_hash: StrictStr
    lines: list[StrictStr]
    summarizer_version: StrictStr
    rebuilt_at: StrictStr

    @property
    def covered_event_range(self) -> tuple[int, int]:
        return (self.covered_start, self.covered_end)

    def verify(self, events: Iterable[Mapping[str, Any]]) -> bool:
        """Does this fragment still describe the transcript it claims to cover?"""
        try:
            fresh = rebuild(events, start=self.covered_start, end=self.covered_end)
        except TranscriptError:
            return False
        return fresh.source_hash == self.source_hash and fresh.lines == self.lines


class SummaryEntry(StrictModel):
    """A summary as a REFERENCE: the range it covers and how to rebuild it."""

    model_config = ConfigDict(extra="forbid")

    schema_version: StrictStr = TRANSCRIPT_SCHEMA_VERSION
    summarizer_version: StrictStr
    covered_start: StrictInt
    covered_end: StrictInt
    source_hash: StrictStr
    lease_generation: StrictInt
    created_at: StrictStr

    @property
    def covered_event_range(self) -> tuple[int, int]:
        return (self.covered_start, self.covered_end)


class SummaryLedger:
    """The summaries of one transcript, and the rule that keeps them honest.

    Constructed WITH the transcript so a summary can be checked against the events
    it claims to cover at the moment it is recorded, not discovered wrong later.
    """

    def __init__(
        self,
        transcript: Iterable[Mapping[str, Any]],
        *,
        clock: Callable[[], float] | None = None,
    ) -> None:
        # The CALLER'S list, not a copy of it: a transcript is append-only and the
        # ledger must see it grow. Taking a snapshot here is precisely the defect the
        # late-summary rule exists to catch -- the ledger would go on refusing
        # summaries of ranges its own frozen view never contained.
        self._transcript = transcript if isinstance(transcript, list) else list(transcript)
        self._clock = clock or time.time
        self._entries: list[SummaryEntry] = []
        # The furthest covered end ANY generation has recorded. A summary covering
        # less than that is late, whoever produced it: accepting it would replace the
        # current projection with an older view of the same conversation.
        self._latest_end: int | None = None

    def _ordered(self) -> list[dict]:
        return sorted(self._transcript, key=lambda event: int(event["sequence"]))

    def entries(self) -> list[SummaryEntry]:
        return list(self._entries)

    def summaries_covering(self, start: int, end: int) -> list[SummaryEntry]:
        """Every recorded summary whose covered range spans the requested range."""
        return [
            entry
            for entry in self._entries
            if entry.covered_start <= start and entry.covered_end >= end
        ]

    def current_range(self) -> tuple[int, int] | None:
        if not self._transcript:
            return None
        ordered = self._ordered()
        return (int(ordered[0]["sequence"]), int(ordered[-1]["sequence"]))

    def record(self, entry: SummaryEntry) -> SummaryEntry:
        """Record one summary, or refuse it loudly.

        Three checks, in the order a lie would be told:

        1. the covered events must actually be in this transcript and contiguous;
        2. the summary's ``source_hash`` must be THE hash of those events -- a hash
           that disagrees means the summary describes a different transcript;
        3. the summary must not be LATE for its generation: if this generation
           already recorded a range that extends further, accepting the older one
           would overwrite the updated range.
        """
        start, end = int(entry.covered_start), int(entry.covered_end)
        try:
            fragment = rebuild(
                self._ordered(), start=start, end=end, clock=lambda: self._clock()
            )
        except TranscriptError as error:
            raise StaleSummary(f"summary covers a range that is not in this transcript: {error}") from error
        if fragment.source_hash != entry.source_hash:
            raise StaleSummary(
                f"summary's source_hash {entry.source_hash[:12]} does not match the "
                f"transcript's {fragment.source_hash[:12]} for range [{start}, {end}]; "
                "it describes a different transcript"
            )
        if self._latest_end is not None and end < self._latest_end:
            raise StaleSummary(
                f"a late summary: it covers up to {end} but the ledger already recorded "
                f"up to {self._latest_end}; accepting it would overwrite the updated "
                "event range with an older view"
            )
        self._entries.append(entry)
        if self._latest_end is None or end > self._latest_end:
            self._latest_end = end
        return entry

    def summarise(
        self,
        *,
        start: int,
        end: int,
        summarizer_version: str,
        lease_generation: int,
    ) -> SummaryEntry:
        """Record a summary for a range, computing the hash from the transcript.

        A range the transcript does not actually cover raises ``StaleSummary`` here
        too: from the ledger's door there is one refusal for "this summary does not
        describe the transcript as it is", whatever the reason.
        """
        try:
            fragment = rebuild(self._ordered(), start=start, end=end, clock=lambda: self._clock())
        except TranscriptError as error:
            raise StaleSummary(f"summary covers a range that is not in this transcript: {error}") from error
        return self.record(
            SummaryEntry(
                summarizer_version=summarizer_version,
                covered_start=start,
                covered_end=end,
                source_hash=fragment.source_hash,
                lease_generation=int(lease_generation),
                created_at=_iso(self._clock()),
            )
        )
