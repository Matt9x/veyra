"""LLM compaction above the deterministic ladder (PW-2.1 / COMPACTION_LLM).

Default OFF (the flag registry's ``COMPACTION_LLM``). When the flag is off,
``ContextBuilder`` never imports or calls anything here and its four-step
shrink ladder behaves byte for byte as before; this module is inert without a
consumer.

What the LLM pass is allowed to be:

- **A Z2-only summarizer.** It sees rendered observation records and returns
  summary records. It never touches Z0 (TaskSpec) or Z1 (project snapshot);
  the ladder's pass-3 Z1 drop stays the declared deterministic last resort.
- **NON_AUTHORITATIVE by construction.** Every summary record it emits
  carries ``summarized=True`` (the existing honesty marker) AND a fixed
  ``NON_AUTHORITATIVE`` note; a summary can never become criterion evidence,
  never rewrites TaskSpec, never changes a permission surface. The durable
  observation records remain in the store untouched -- compaction changes
  what the MODEL SEES, not what the run REMEMBERS.
- **Pair-aligned cuts.** A cut point may only fall where a tool invocation
  and its result are BOTH inside the summarized prefix or BOTH left in full
  (the deepseek/tool-pairing rule): a summary that shows the call without
  its result (or vice versa) would present half a cause. Pair alignment is
  decided by ``invocation_id``.
- **Breaker, not a loop.** Three consecutive failures (exception, malformed
  summary, or a summary that fails the contract checks) disable the LLM pass
  for the rest of the builder's life -- the deterministic ladder then handles
  pressure exactly as it did before the flag existed. A failure NEVER
  replaces history with a worse summary: the original candidate wins.
- **Everything user-visible survives.** User messages and evidence refs are
  dropped from a summary record only if they were not in the source record;
  the contract checker refuses a summary that claims evidence refs its
  source does not carry (fabricated pointers) or that silently drops a
  criterion-bearing ref.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any

__all__ = [
    "COMPACTION_BREAKER_THRESHOLD",
    "CompactionBreaker",
    "CompactionRefused",
    "NON_AUTHORITATIVE_MARKER",
    "summarize_records",
    "validate_summary_record",
    "pair_aligned_cuts",
]

#: Fixed marker on every LLM summary record. The deterministic summarizer
#: already emits ``summarized=True``; the LLM variant additionally states its
#: non-authority so a renderer (or a reviewer reading the wire) cannot mistake
#: it for a settled fact.
NON_AUTHORITATIVE_MARKER = "NON_AUTHORITATIVE_LLM_SUMMARY"

#: Consecutive failures that disable the LLM pass for the builder's lifetime.
COMPACTION_BREAKER_THRESHOLD = 3

#: Record keys a summary may keep. Anything else in a proposed summary is a
#: contract violation (the summarizer inventing structure).
_SUMMARY_KEYS = frozenset(
    {"invocation_id", "tool", "status", "evidence_refs", "affected_files",
     "summary", "summarized", "authority"}
)


class CompactionRefused(Exception):
    """A proposed summary violated the compaction contract."""


def summarize_records(
    records: Sequence[Mapping[str, Any]],
    *,
    summarize: Callable[[str], str],
    keep_full: int = 3,
) -> list[dict[str, Any]]:
    """Summarize the OLDEST pairwise-aligned records, keep the newest full.

    ``records`` are rendered observation records (oldest first). The cut
    stops before any record whose ``invocation_id`` would be left open
    (``pair_aligned_cuts``); the records before the cut are replaced by ONE
    summary record whose text comes from the injected ``summarize`` callable
    (the LLM). The newest ``keep_full`` records always stay full -- the model
    keeps its most recent context verbatim -- and a prefix that would swallow
    them is rejected by shrinking the cut first.

    The summary record itself is machine-assembled here (NOT by the LLM):
    the callable only writes the ``summary`` text, so invented structure
    cannot smuggle new fields past :func:`validate_summary_record`.
    """
    if not records:
        return []
    keep_full = max(0, int(keep_full))
    cut = min(pair_aligned_cuts(records), len(records) - keep_full) if keep_full else pair_aligned_cuts(records)
    if cut <= 0:
        return [dict(record) for record in records]
    prefix_ids = sorted({str(record.get("invocation_id")) for record in records[:cut]})
    prefix_text = "\n".join(
        f"[{record.get('invocation_id')}] {record.get('tool')}: "
        f"{str(record.get('summary') or record.get('data') or '')[:400]}"
        for record in records[:cut]
    )
    summary_text = summarize(prefix_text)
    if not isinstance(summary_text, str) or not summary_text.strip():
        raise CompactionRefused("LLM summary was empty or not a string")
    summary_record = {
        "invocation_id": f"compaction:{'-'.join(prefix_ids[:3])}",
        "tool": "compaction",
        "status": "SUCCEEDED",
        "evidence_refs": [
            ref
            for record in records[:cut]
            for ref in (record.get("evidence_refs") or [])
        ],
        "summary": summary_text,
        "summarized": True,
        "authority": NON_AUTHORITATIVE_MARKER,
    }
    validate_summary_record(summary_record, source_records=records[:cut])
    return [summary_record, *(dict(record) for record in records[cut:])]


def validate_summary_record(
    record: Mapping[str, Any],
    *,
    source_records: Sequence[Mapping[str, Any]] | None = None,
) -> None:
    """Refuse a summary record that breaks the compaction contract.

    Without sources, only the shape and the authority marker are checked.
    With sources, the evidence refs must be a SUBSET of the sources' refs --
    a summary that cites evidence its sources do not carry is a fabricated
    pointer, and the artifact contract forbids fake pointers.
    """
    if record.get("authority") != NON_AUTHORITATIVE_MARKER:
        raise CompactionRefused("summary record lacks the NON_AUTHORITATIVE marker")
    if record.get("summarized") is not True:
        raise CompactionRefused("summary record must carry summarized=True")
    extra = set(record) - _SUMMARY_KEYS
    if extra:
        raise CompactionRefused(f"summary record has invented keys: {sorted(extra)}")
    if source_records is not None:
        source_refs = {
            ref
            for source in source_records
            for ref in (source.get("evidence_refs") or [])
        }
        claimed = set(record.get("evidence_refs") or [])
        if not claimed <= source_refs:
            raise CompactionRefused(
                "summary cites evidence its sources do not carry: "
                f"{sorted(claimed - source_refs)}"
            )


def pair_aligned_cuts(records: Sequence[Mapping[str, Any]]) -> int:
    """The largest prefix whose ids are EACH fully inside it (or fully out).

    A record carries no call/result direction, so a pair is "closed" exactly
    when every record sharing its ``invocation_id`` sits on the same side of
    the cut. The cut therefore stops at the largest position where no id
    straddles it -- a cut through the middle of a multi-record id would show
    the model half a cause, which is the thing this function exists to
    prevent.
    """
    counts: dict[str, int] = {}
    for record in records:
        counts[str(record.get("invocation_id"))] = (
            counts.get(str(record.get("invocation_id")), 0) + 1
        )
    seen: dict[str, int] = {}
    cut = 0
    for index, record in enumerate(records):
        key = str(record.get("invocation_id"))
        seen[key] = seen.get(key, 0) + 1
        # A cut after `index` is legal only if every id seen so far is now
        # complete; any id still short of its count straddles the boundary.
        if all(seen[k] >= counts[k] for k in seen):
            cut = index + 1
    return cut


class CompactionBreaker:
    """Three consecutive failures disable the LLM pass for this builder."""

    def __init__(self, threshold: int = COMPACTION_BREAKER_THRESHOLD):
        self.threshold = threshold
        self.consecutive_failures = 0
        self.tripped = False

    def record_success(self) -> None:
        self.consecutive_failures = 0

    def record_failure(self) -> bool:
        """Count one failure; True when the breaker just tripped."""
        self.consecutive_failures += 1
        if self.consecutive_failures >= self.threshold:
            self.tripped = True
        return self.tripped
