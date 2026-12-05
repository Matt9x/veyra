"""Durable steering inbox (PW-3.3 / DURABLE_INBOX, default OFF).

pi's two queues with opencode's durability, adapted to the runner's single
boundary seam (``_apply_steering``):

- **Two queues, two delivery rules.** A STEER entry is consumed at the next
  boundary, and the boundary keeps consuming until the steer queue is empty
  (a steer is a course correction -- it must not sit behind an older steer
  that is about to be superseded anyway; the LAST steer before the boundary
  is the operative one, so draining to empty is correct). A FOLLOWUP entry
  is promoted ONE PER BOUNDARY (it is content for a future turn, not a
  correction to this one; flooding one turn with every queued message is
  exactly the behavior the boundary exists to prevent).
- **At most once.** An entry is removed from the durable queue BEFORE its
  content is applied; a crash between removal and application loses the
  entry (recorded in ``dropped``), never delivers it twice. Delivery
  bookkeeping is the queue's, not the consumer's.
- **Durable.** Every mutation appends to an on-disk journal (JSON lines)
  whose replay reconstructs the queue; the in-memory view is a projection,
  never the authority. The journal lives under the caller's state directory.
- **Authority boundary unchanged.** The inbox moves TEXT. What a consumer
  may do with a steered goal is exactly what ``LongTaskController.steer``
  already allows (goal, nothing else); follow-up content rides the same
  Z4 current-turn channel as any user text. The queue can never add a
  permission, extend a budget, or alter a TaskSpec.

Default OFF: nothing imports the runtime path until the runner resolves the
flag, and every existing steering call site is byte-identical without it.
"""
from __future__ import annotations

import json
import time
from pathlib import Path

__all__ = [
    "MAX_INBOX_ENTRIES",
    "MAX_INBOX_TEXT_CHARS",
    "DurableInbox",
    "InboxEntry",
]

#: Queue depth ceiling: a run whose operator queued this many unread entries
#: has a different problem than a longer queue would solve.
MAX_INBOX_ENTRIES = 64

#: One entry's text is a steering sentence or a follow-up message, not a
#: second TaskSpec. Longer input is refused (not truncated -- truncation
#: would silently change intent).
MAX_INBOX_TEXT_CHARS = 4000


class InboxEntry(dict):
    """One queued message. Keys: kind, text, seq, queued_at, source."""


class DurableInbox:
    """The operator's durable two-queue message channel for one run."""

    def __init__(self, journal_path: Path | str):
        self.journal_path = Path(journal_path)
        self.journal_path.parent.mkdir(parents=True, exist_ok=True)
        # in-memory projections, rebuilt from the journal by _replay
        self._steer: list[InboxEntry] = []
        self._followup: list[InboxEntry] = []
        self._seq = 0
        self._dropped: list[dict] = []
        self._replay()

    # -- journal mechanics ----------------------------------------------------

    def _replay(self) -> None:
        self._steer, self._followup, self._seq, dropped = [], [], 0, []
        if not self.journal_path.exists():
            return
        for line in self.journal_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                # A torn tail line (crash mid-write) loses exactly that line,
                # never poisons the queue.
                dropped.append({"reason": "torn_line"})
                continue
            op = record.get("op")
            kind = record.get("kind")
            if op == "push" and kind in ("steer", "followup"):
                self._seq = max(self._seq, int(record.get("seq", 0)))
                entry = InboxEntry(
                    kind=kind,
                    text=str(record.get("text", "")),
                    seq=self._seq,
                    queued_at=record.get("queued_at", ""),
                    source=str(record.get("source", "user")),
                )
                (self._steer if kind == "steer" else self._followup).append(entry)
            elif op == "pop":
                queue = self._steer if kind == "steer" else self._followup
                for index, entry in enumerate(queue):
                    if entry.get("seq") == record.get("seq"):
                        queue.pop(index)
                        break
            else:
                dropped.append({"reason": "unknown_op", "op": op})
        self._dropped = dropped

    def _append(self, record: dict) -> None:
        with self.journal_path.open("a", encoding="utf-8") as journal:
            journal.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")

    # -- operator API ----------------------------------------------------------

    def push(self, kind: str, text: str, *, source: str = "user") -> InboxEntry:
        """Queue one entry. Steer and follow-up are the only kinds."""
        if kind not in ("steer", "followup"):
            raise ValueError(f"unknown inbox kind {kind!r}")
        if not isinstance(text, str) or not text.strip():
            raise ValueError("inbox text cannot be empty")
        if len(text) > MAX_INBOX_TEXT_CHARS:
            raise ValueError(
                f"inbox text exceeds {MAX_INBOX_TEXT_CHARS} chars; send the rest as a follow-up"
            )
        total = len(self._steer) + len(self._followup)
        if total >= MAX_INBOX_ENTRIES:
            raise ValueError(f"inbox is full ({MAX_INBOX_ENTRIES} entries)")
        self._seq += 1
        entry = InboxEntry(
            kind=kind,
            text=text.strip(),
            seq=self._seq,
            queued_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            source=source,
        )
        self._append({"op": "push", **entry})
        (self._steer if kind == "steer" else self._followup).append(entry)
        return entry

    # -- boundary API (the runner consumes here) --------------------------------

    def drain_steers(self) -> list[InboxEntry]:
        """Remove and return EVERY pending steer, oldest first (at most once)."""
        drained = list(self._steer)
        for entry in drained:
            self._append({"op": "pop", "kind": "steer", "seq": entry["seq"]})
        self._steer.clear()
        return drained

    def promote_followup(self) -> InboxEntry | None:
        """Remove and return the OLDEST follow-up, one per boundary."""
        if not self._followup:
            return None
        entry = self._followup.pop(0)
        self._append({"op": "pop", "kind": "followup", "seq": entry["seq"]})
        return entry

    # -- inspection --------------------------------------------------------------

    def pending(self) -> dict[str, int]:
        return {"steer": len(self._steer), "followup": len(self._followup)}

    @property
    def dropped_records(self) -> list[dict]:
        return list(self._dropped)
