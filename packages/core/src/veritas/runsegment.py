"""Run segment model (WP-08b).

What a segment is
-----------------
One execution span that HELD a lease: a process that opened a segment, did work
under an owner, and either finished or died. The source design (section 4.5) names
the durable facts -- lease owner, heartbeat, resume generation, checkpoint -- and
this module is the model for them, aligned with the two places they already exist:

* ``lease.py`` owns the lease itself. A segment's ``generation`` IS the lease's
  generation, because ``longtask.py`` already records
  ``state.resume_generation = decision.lease.generation``; inventing a second
  numbering would make "which attempt is this?" have two answers.
* ``store.py`` persists the rows (``run_segments``, keyed by run + generation).
  This module is the pure model and the ledger over them; WP-08c is what wires
  the ledger into the recovery path, so nothing here touches a store.

The one rule that matters
-------------------------
A generation is claimed once. The ledger refuses a segment whose generation is not
exactly ``resume_generation + 1``, and it refuses opening a second segment while the
previous one still holds a lease that RESERVES the task (``RunLease.reserves_at`` --
a lost-but-unexpired lease still reserves). Those two refusals are the whole
single-writer story at segment granularity: two concurrent leases cannot produce the
same generation, and a dead process cannot be joined by a live one.

Pure logic
----------
No store, no IO, and the clock is injectable -- which is also how the crash-recovery
acceptance is tested: a crash is a segment that never closed, and the next segment
may only open once that segment's lease has stopped reserving.
"""

from __future__ import annotations

import time
from datetime import datetime, timezone
from enum import Enum
from typing import Callable

from pydantic import ConfigDict, StrictFloat, StrictInt, StrictStr

from .contracts import StrictModel
from .lease import RunLease

SEGMENT_SCHEMA_VERSION = "v1"


class SegmentState(str, Enum):
    OPEN = "OPEN"
    CLOSED = "CLOSED"


class SegmentErrorCode(str, Enum):
    """Versioned refusal codes, in the same discipline as the lease's."""

    SEGMENT_UNKNOWN = "SEGMENT_UNKNOWN"
    SEGMENT_ALREADY_OPEN = "SEGMENT_ALREADY_OPEN"
    SEGMENT_GENERATION_TAKEN = "SEGMENT_GENERATION_TAKEN"
    SEGMENT_ALREADY_CLOSED = "SEGMENT_ALREADY_CLOSED"


class SegmentError(RuntimeError):
    def __init__(self, code: SegmentErrorCode, message: str) -> None:
        super().__init__(message)
        self.code = code.value


class RunSegment(StrictModel):
    """One lease-holding execution span. Frozen fields, mutable only in closing."""

    model_config = ConfigDict(extra="forbid")

    schema_version: StrictStr = SEGMENT_SCHEMA_VERSION
    task_id: StrictStr
    generation: StrictInt
    lease_id: StrictStr
    lease_owner: StrictStr
    lease_heartbeat_at: StrictFloat
    opened_at: StrictStr
    closed_at: StrictStr | None = None
    close_reason: StrictStr | None = None
    checkpoint_ref: StrictStr | None = None

    @property
    def state(self) -> SegmentState:
        return SegmentState.CLOSED if self.closed_at is not None else SegmentState.OPEN


class SegmentLedger:
    """The segment order of one task, in memory. WP-08c persists it."""

    def __init__(self, *, clock: Callable[[], float] | None = None) -> None:
        self._clock = clock or time.time
        self._segments: dict[str, list[RunSegment]] = {}
        # The lease each OPEN segment was opened under, kept so the reservation rule
        # can be applied at the moment somebody tries to open the next one. Not a
        # model field: the store's run_segments table does not carry an expiry, and
        # this ledger is the only reader that needs it.
        self._open_leases: dict[str, RunLease] = {}

    # -- reads -----------------------------------------------------------------

    def segments(self, task_id: str) -> list[RunSegment]:
        """Every segment of a task, oldest first. Ordered, never re-sorted later."""
        return list(self._segments.get(str(task_id), []))

    def segment(self, task_id: str, generation: int) -> RunSegment | None:
        for segment in self.segments(task_id):
            if segment.generation == int(generation):
                return segment
        return None

    def open_segment(self, task_id: str) -> RunSegment | None:
        """The segment currently running, or the last one that was.

        A crash leaves its segment OPEN forever -- the process that would have closed
        it is gone -- so a task that recovered three times has four OPEN segments and
        only the LAST one is current. The older ones are kept exactly as they were:
        they are the record of what each attempt did, and closing them after the fact
        would be writing history.
        """
        current = None
        for segment in self.segments(task_id):
            if segment.state is SegmentState.OPEN:
                current = segment
        return current

    def resume_generation(self, task_id: str) -> int:
        """How many segments this task has opened. 0 for one that never ran."""
        segments = self._segments.get(str(task_id), [])
        return max((segment.generation for segment in segments), default=0)

    # -- opening ---------------------------------------------------------------

    def open(self, task_id: str, *, lease: RunLease, checkpoint_ref: str | None = None) -> RunSegment:
        """Open the next segment, under the lease that authorises it.

        Two refusals, and both are the single-writer story:

        * the generation must be EXACTLY the next one. A lease that arrives with a
          generation this task has already used is either a duplicate delivery or two
          managers agreeing on one number -- either way, two writers claiming the same
          attempt, and the ledger refuses rather than renumbering one of them.
        * the previous segment must have stopped reserving. A crash leaves a segment
          OPEN with a lease that still reserves until it expires; a recovery may open
          the next segment only once that reservation has lapsed. This is the
          lease/module's own rule, applied where it becomes a segment.
        """
        task_id = str(task_id)
        expected = self.resume_generation(task_id) + 1
        if int(lease.generation) != expected:
            raise SegmentError(
                SegmentErrorCode.SEGMENT_GENERATION_TAKEN,
                f"segment generation {lease.generation} is not the next one "
                f"({expected}); one generation is one attempt",
            )
        current = self.open_segment(task_id)
        if current is not None:
            held = self._open_leases.get(task_id)
            if held is not None and held.reserves_at(self._clock()):
                raise SegmentError(
                    SegmentErrorCode.SEGMENT_ALREADY_OPEN,
                    f"segment {current.generation} still reserves the task through "
                    f"lease {held.lease_id}; a second segment may not open until the "
                    "reservation lapses",
                )
        segment = RunSegment(
            task_id=task_id,
            generation=int(lease.generation),
            lease_id=lease.lease_id,
            lease_owner=lease.owner,
            lease_heartbeat_at=lease.heartbeat_at,
            opened_at=self._iso(self._clock()),
            checkpoint_ref=checkpoint_ref,
        )
        self._segments.setdefault(task_id, []).append(segment)
        self._open_leases[task_id] = lease
        return segment

    # -- closing ---------------------------------------------------------------

    def close(self, task_id: str, generation: int, *, reason: str) -> RunSegment:
        segment = self.segment(task_id, generation)
        if segment is None:
            raise SegmentError(SegmentErrorCode.SEGMENT_UNKNOWN, f"no segment {generation} for {task_id!r}")
        if segment.state is SegmentState.CLOSED:
            raise SegmentError(
                SegmentErrorCode.SEGMENT_ALREADY_CLOSED,
                f"segment {generation} is already closed ({segment.close_reason})",
            )
        segment.closed_at = self._iso(self._clock())
        segment.close_reason = str(reason)
        if self.open_segment(task_id) is None:
            self._open_leases.pop(task_id, None)
        return segment

    def _iso(self, seconds: float) -> str:
        return datetime.fromtimestamp(seconds, timezone.utc).isoformat(timespec="milliseconds")
