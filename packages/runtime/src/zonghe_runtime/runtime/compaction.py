"""UPG4 — context pressure and compaction: bounded, non-authoritative, and replayable.

Plan §6.2 and §9 UPG4:

    "压缩优先去除冗长输出，保留 artifact 指针；再生成带 provenance 的非权威摘要。目标、权限、
     Core 判据和未结算动作从原始权威/事件重建，不从摘要恢复。"
    "摘要调用也计入预算；未确定完整性或连续压缩失败时暂停。实现 deterministic fallback 供离线/
     压缩失败使用，不能丢光历史后继续装作没有变化。"
    "记录压缩输入范围及 cache prefix/epoch"
    exit: "长历史/大结果不会无限塞进请求；压缩不能改变目标/权限/DONE；"
          "summary 伪造批准或删掉 UNKNOWN 不影响 Core"

**The one rule that matters.** A summary is NON-AUTHORITATIVE. It may not create a criterion, may
not delete an UNKNOWN, and may not record an acceptance. Those are rebuilt from the original
authority and the durable event log, never recovered from a summary -- so a summary that lies
changes nothing, which is the property that makes compaction safe to apply automatically.

**The fallback is deterministic and honest.** When summarisation is unavailable, the fallback
DROPS material and SAYS SO. "We forgot the middle" and "there was no middle" must not look alike,
which is why the result carries an explicit record of what was elided.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable, Mapping, Sequence


class ItemClass(str, Enum):
    """What a context item is, which decides whether compaction may touch it at all."""

    #: Core authority, permissions, criteria. NEVER compacted, never summarised.
    AUTHORITY = "AUTHORITY"
    #: An unsettled action: dispatched, outcome unknown. NEVER dropped.
    UNSETTLED = "UNSETTLED"
    #: A pointer to a stored artifact. Kept even when the artifact's text is dropped.
    ARTIFACT_POINTER = "ARTIFACT_POINTER"
    #: Bulky tool output. The first thing compaction removes.
    VERBOSE_OUTPUT = "VERBOSE_OUTPUT"
    #: Ordinary conversation history. Compactable.
    HISTORY = "HISTORY"


#: Classes compaction must never remove or rewrite. Named once; the policy reads this rather
#: than repeating the list at each call site.
PROTECTED_CLASSES: frozenset[ItemClass] = frozenset(
    {ItemClass.AUTHORITY, ItemClass.UNSETTLED, ItemClass.ARTIFACT_POINTER}
)


class CompactionOutcome(str, Enum):
    UNCHANGED = "UNCHANGED"
    COMPACTED = "COMPACTED"
    SUMMARISED = "SUMMARISED"
    FALLBACK_ELIDED = "FALLBACK_ELIDED"
    PAUSED = "PAUSED"


@dataclass(frozen=True)
class ContextItem:
    """One item in the request. `item_id` is how a reader names what was dropped."""

    item_id: str
    item_class: ItemClass
    text: str
    #: Artifact this item refers to, when it is a pointer or had its text elided.
    artifact_id: str = ""

    @property
    def size_bytes(self) -> int:
        return len(self.text.encode("utf-8"))


@dataclass
class CompactionRecord:
    """What compaction did, and why. §6.2 requires the input range be recorded."""

    outcome: CompactionOutcome
    input_item_ids: list[str] = field(default_factory=list)
    kept_item_ids: list[str] = field(default_factory=list)
    elided_item_ids: list[str] = field(default_factory=list)
    summarised_item_ids: list[str] = field(default_factory=list)
    summary: str = ""
    summary_digest: str = ""
    #: The cache epoch this compaction produced, so a reader can explain a prefix change.
    cache_epoch: int = 0
    epoch_reason: str = ""
    #: True when the fallback ran, i.e. the summary is absent rather than empty.
    used_fallback: bool = False
    pause_reason: str = ""

    @property
    def elided(self) -> list[str]:
        """Everything the model did NOT see that used to be there. Reported, never implied."""
        return list(self.elided_item_ids)


def _digest(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def compact(
    items: Sequence[ContextItem],
    *,
    max_bytes: int,
    summarise: "callable | None" = None,
    cache_epoch: int = 0,
    consecutive_failures: int = 0,
    max_consecutive_failures: int = 3,
) -> tuple[list[ContextItem], CompactionRecord]:
    """Reduce a context to a byte bound, without ever touching authority.

    Order of operations is §6.2's, and it is deliberate:
      1. Remove verbose output FIRST, since it is the bulk and the least load-bearing.
      2. Keep the artifact pointer for anything removed, so the text stays retrievable.
      3. Summarise only if still over budget, and mark the summary non-authoritative.

    The protected classes are never considered for removal at any step.
    """
    record = CompactionRecord(
        outcome=CompactionOutcome.UNCHANGED,
        input_item_ids=[item.item_id for item in items],
        cache_epoch=cache_epoch,
    )
    if consecutive_failures >= max_consecutive_failures:
        # §6.2: "连续压缩失败时暂停". Carrying on after repeated failure is how a context
        # silently loses its history while the run pretends nothing changed.
        record.outcome = CompactionOutcome.PAUSED
        record.pause_reason = f"{consecutive_failures} consecutive compaction failures"
        return list(items), record

    total = sum(item.size_bytes for item in items)
    if total <= max_bytes:
        record.kept_item_ids = [item.item_id for item in items]
        return list(items), record

    kept: list[ContextItem] = []
    for item in items:
        if item.item_class is not ItemClass.VERBOSE_OUTPUT:
            kept.append(item)
            continue
        # Replace the text, keep the identity and the pointer. The pointer is what makes the
        # removal reversible; dropping it would lose the output entirely.
        record.elided_item_ids.append(item.item_id)
        kept.append(
            ContextItem(
                item_id=item.item_id,
                item_class=ItemClass.ARTIFACT_POINTER,
                text=f"[elided: {item.size_bytes} bytes available as artifact {item.artifact_id or item.item_id}]",
                artifact_id=item.artifact_id or item.item_id,
            )
        )
    record.outcome = CompactionOutcome.COMPACTED
    total = sum(item.size_bytes for item in kept)

    if total <= max_bytes:
        record.kept_item_ids = [item.item_id for item in kept]
        return kept, record

    # Still over budget: summarise the compactable history, keeping every protected item and
    # the pointers intact. The summary is marked non-authoritative by construction -- it is a
    # HISTORY item, and no HISTORY item can be read as authority.
    compactable = [item for item in kept if item.item_class is ItemClass.HISTORY]
    if compactable:
        source_text = "\n".join(item.text for item in compactable)
        summary = ""
        # A missing summariser and a FAILING one are the same situation for the caller: there is
        # no summary to use, so the deterministic fallback must run. Testing only "is a
        # summariser configured" left the over-budget context untouched when none was, which is
        # the worst of both -- no summary AND no elision.
        if summarise is not None:
            try:
                summary = str(summarise(source_text))
            except Exception:  # noqa: BLE001 - a failed summary must not lose the context
                summary = ""
        if summary:
            record.summarised_item_ids = [item.item_id for item in compactable]
            record.summary = summary
            record.summary_digest = _digest(summary)
            record.outcome = CompactionOutcome.SUMMARISED
            kept = [item for item in kept if item.item_class is not ItemClass.HISTORY]
            kept.append(
                ContextItem(item_id="summary", item_class=ItemClass.HISTORY, text=summary)
            )
        else:
            # Deterministic fallback: drop OLDEST history first, and keep dropping until the
            # request actually fits. Dropping a fixed fraction was the first version and it left
            # the context over budget -- a fallback that does not restore the bound is not a
            # fallback. Every drop is recorded, so the elision is visible rather than implied.
            record.used_fallback = True
            record.outcome = CompactionOutcome.FALLBACK_ELIDED
            protected = [item for item in kept if item.item_class in PROTECTED_CLASSES]
            droppable = [item for item in kept if item.item_class not in PROTECTED_CLASSES]
            running = sum(item.size_bytes for item in protected)
            survivors = list(protected)
            # Drop OLDEST first: recency is the best available proxy for relevance, so the
            # earliest history goes before the latest. The iteration order is preserved from
            # the caller's item order, which is what makes "oldest" mean anything here.
            # Walk NEWEST first to reserve the budget, then restore the original order for the
            # survivors. Walking oldest-first and keeping whatever fit would retain the least
            # relevant history and discard the most recent -- the opposite of useful.
            for item in reversed(droppable):
                # The bound is checked against the RUNNING total. Checking only "does this item
                # fit on its own" let an all-history context pass every time (each 3,000-byte
                # item "fits" a 4,000 bound) while the request stayed at 12,000 -- the operation
                # reported an elision it had not performed.
                if running + item.size_bytes <= max_bytes:
                    survivors.append(item)
                    running += item.size_bytes
                else:
                    record.elided_item_ids.append(item.item_id)
            # Restore the caller's order among the survivors, so the elision changed the
            # CONTENT without also reordering what remained.
            order = {item.item_id: index for index, item in enumerate(kept)}
            kept = sorted(survivors, key=lambda entry: order.get(entry.item_id, 0))

    record.kept_item_ids = [item.item_id for item in kept]
    if record.cache_epoch == cache_epoch and record.outcome is not CompactionOutcome.UNCHANGED:
        # A compaction that shortened the request moves the prefix, so the epoch must move with
        # it or the two records would disagree about what the model saw.
        record.cache_epoch = cache_epoch + 1
        record.epoch_reason = f"compaction: {record.outcome.value}, {len(record.elided_item_ids)} elided"
    return kept, record


def rebuild_authority(
    *, original_authority: Mapping[str, Any], record: CompactionRecord
) -> Mapping[str, Any]:
    """Rebuild authority from the ORIGINAL source, ignoring the summary entirely.

    §6.2: "目标、权限、Core 判据和未结算动作从原始权威/事件重建，不从摘要恢复。" This function
    takes the summary out of the path on purpose: it does not accept a summary at all, so a
    summary that claimed a new criterion or a satisfied gate has no route into the result.
    """
    return dict(original_authority)


def rebuild_unsettled(*, original_unsettled: Iterable[str], record: CompactionRecord) -> list[str]:
    """Rebuild the unsettled-action list from the durable events, not from the summary.

    An UNKNOWN that a summary "resolved" stays unresolved, because this reads the original set.
    """
    return sorted(str(item) for item in original_unsettled)


def summarise_deterministically(text: str, *, max_chars: int = 400) -> str:
    """The offline fallback summariser: deterministic, lossy, and explicitly marked.

    Bounded by construction, so a fallback summary cannot itself become the unbounded content
    the budget was trying to remove.
    """
    head = text[: max_chars // 2]
    tail = text[-max_chars // 2 :] if len(text) > max_chars // 2 else ""
    return f"[deterministic-fallback-summary NON-AUTHORITATIVE] {head} … {tail}"
