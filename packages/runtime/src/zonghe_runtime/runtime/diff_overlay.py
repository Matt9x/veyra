"""DD3 — the diff overlay's data plane: journal records → presentable diff entries.

**Faithful presentation, not re-derivation** (DD3 preflight §2.1). Everything here is a projection
of Core-format journal records plus **disk facts**; no before/after is recomputed, no content is
invented:

- `before_content`/`before_sha`/`after_sha` are the journal's record of what was captured
  and what landed;
- the **current** content is read from the workspace and is always labelled as what it is —
  the disk's fact now, not a journal claim;
- when the disk's content matches neither `after_sha` nor `before_sha`, the entry is a
  **conflict**: someone changed the file after the last recorded write. The overlay says conflict
  first, because showing a diff between "Veritas last wrote" and "the disk now" as if it were the
  run's change would let a user believe the difference is the run's.

The four dispositions and their UI obligations (preflight §1.1):

- `applied`        — the file still holds what the run wrote. Diffable.
- `already_reverted` — an idempotent no-op, **not an error**; the UI must not render it red.
- `missing`        — the journal says applied but the file is gone; presented honestly.
- `conflict`       — external change; presented loudly, never silently skipped, never
  downgraded to "partially succeeded".

The optional unified-diff body is generated with `difflib` over the journal's before-content and
the disk's current content — a rendering of two already-recorded facts, never a third source.
"""

from __future__ import annotations

import difflib
import hashlib
from dataclasses import dataclass, field
from pathlib import Path

from .edit_journal import BINARY_CONTENT_SHA, EditJournal, EditRecord

#: The four dispositions. `status`/`outcome` stay the journal's own words; this is the
#: presentation axis the UI renders from.
DISPOSITION_CONFLICT = "conflict"
DISPOSITION_APPLIED = "applied"
DISPOSITION_ALREADY_REVERTED = "already_reverted"
DISPOSITION_MISSING = "missing"

#: An entry whose current content cannot be decoded: shown as binary, never diffed as text.
CONTENT_BINARY = "BINARY"


def _text_sha(target: Path) -> str | None:
    """The disk fact: hash of the decoded text, `BINARY` if undecodable, None if absent."""
    if not target.exists():
        return None
    try:
        text = target.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return CONTENT_BINARY
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class DiffEntry:
    """One journaled path, as the overlay presents it. Every journal field survives."""

    seq: int
    path: str
    tool: str
    status: str
    restoreable: bool
    outcome: str | None
    outcome_reason: str | None
    captured_at: str
    before_sha: str | None
    after_sha: str | None
    # The disk's fact now, and which recorded hash (if any) it matches.
    current_sha: str | None
    # One of the four DISPOSITION_* words.
    disposition: str
    # "disk" or "journal" — never a merged field. The UI labels the source.
    current_source: str = "disk"
    # Present only for text-to-text entries; a rendering, not a record.
    unified_diff: str | None = None
    before_content: str | None = None
    current_content: str | None = None
    notes: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class DiffOverlay:
    """The whole overlay: entries plus the journal's honest-gap buckets."""

    entries: tuple[DiffEntry, ...]
    applied_paths: tuple[str, ...]
    unknown_paths: tuple[str, ...]
    conflict_paths: tuple[str, ...]
    missing_paths: tuple[str, ...]
    already_reverted_paths: tuple[str, ...]

    def to_json(self) -> dict:
        """The wire shape: every field, no invention. Lists are tuples on the wire."""
        return {
            "entries": [entry.__dict__ for entry in self.entries],
            "applied_paths": list(self.applied_paths),
            "unknown_paths": list(self.unknown_paths),
            "conflict_paths": list(self.conflict_paths),
            "missing_paths": list(self.missing_paths),
            "already_reverted_paths": list(self.already_reverted_paths),
        }


#: D4b -- bounds for the review projection: the same settled facts, never an unbounded frame.
MAX_REVIEW_FILES = 64
MAX_REVIEW_DIFF_CHARS = 48 * 1024


def review_change_projection(workspace: Path, journal: EditJournal, *,
                             paths: set[str] | None = None,
                             max_entries: int = MAX_REVIEW_FILES,
                             max_diff_chars: int = MAX_REVIEW_DIFF_CHARS) -> dict:
    """The settled before/after/current projection a review surface renders (D4b).

    Facts only: each entry carries the overlay's own disposition and recorded/disk hashes
    plus a bounded line-level rendering. `changed` is an *actual-change re-check* (the disk
    still equals the recorded after bytes), never a claim that the review should accept.
    """
    # include_content exists so the overlay builds its line-level rendering; the projection
    # below never copies the raw before/current bodies onto the wire.
    overlay = build_overlay(workspace, journal, include_content=True)
    files: list[dict] = []
    used = 0
    truncated = False
    for entry in overlay.entries:
        if paths is not None and entry.path not in paths:
            continue
        if len(files) >= max_entries:
            truncated = True
            break
        diff = entry.unified_diff or ""
        cut = bool(diff) and len(diff) > max_diff_chars - used
        if cut:
            diff = diff[: max(0, max_diff_chars - used)]
            truncated = True
        used += len(diff)
        files.append(dict(
            path=entry.path, tool=entry.tool, status=entry.status, outcome=entry.outcome,
            beforeSha=entry.before_sha, afterSha=entry.after_sha, currentSha=entry.current_sha,
            disposition=entry.disposition,
            changed=bool(entry.disposition == DISPOSITION_APPLIED
                         and entry.after_sha is not None
                         and entry.after_sha != BINARY_CONTENT_SHA
                         and entry.current_sha == entry.after_sha),
            unifiedDiff=diff, diffTruncated=cut))
    selected = overlay.entries if paths is None else tuple(e for e in overlay.entries if e.path in paths)
    return dict(files=files, truncated=truncated, entryCount=len(selected),
                conflictPaths=sorted(e.path for e in selected if e.disposition == DISPOSITION_CONFLICT),
                missingPaths=sorted(e.path for e in selected if e.disposition == DISPOSITION_MISSING))


def build_overlay(workspace: Path, journal: EditJournal, *, include_content: bool = False,
                  diff_context_lines: int = 3) -> DiffOverlay:
    """Project the journal plus the disk into the overlay. The one place dispositions are decided."""
    journal.load()
    entries: list[DiffEntry] = []
    conflicts: list[str] = []
    reverted: list[str] = []
    missing: list[str] = []

    for record in journal.entries():
        if record.status != "applied":
            # A captured-but-unconfirmed record is the crash window, not a landed edit: the
            # overlay reports it as unknown-gap material through the journal's own buckets, and
            # as an entry only when `include_content` asks for the full picture.
            continue
        target = workspace / record.path
        current = _text_sha(target)

        notes: list[str] = []
        unified: str | None = None
        before_content = record.before_content
        current_content: str | None = None

        if current is None:
            disposition = DISPOSITION_MISSING
        elif current == CONTENT_BINARY or not record.restoreable:
            disposition = DISPOSITION_CONFLICT if not record.restoreable else DISPOSITION_APPLIED
            if current == CONTENT_BINARY:
                notes.append(
                    "the file on disk is not decodable as text, so it is shown as binary "
                    "and not diffed"
                )
            if not record.restoreable:
                notes.append(
                    "no decodable before-content was captured, so this path can never be "
                    "rolled back; it is conflict-preserved"
                )
        elif record.after_sha is not None and current == record.after_sha:
            disposition = DISPOSITION_APPLIED
        elif record.before_sha is not None and current == record.before_sha:
            disposition = DISPOSITION_ALREADY_REVERTED
        else:
            disposition = DISPOSITION_CONFLICT
            notes.append(
                "the file changed after the run's last recorded write: the difference shown "
                "is between what the run wrote and what is on disk now, and it may be yours"
            )

        if include_content and disposition in (
            DISPOSITION_APPLIED, DISPOSITION_ALREADY_REVERTED, DISPOSITION_CONFLICT
        ):
            try:
                current_content = target.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                current_content = None
            if before_content is not None and current_content is not None:
                unified = "".join(
                    difflib.unified_diff(
                        (before_content or "").splitlines(keepends=True),
                        (current_content or "").splitlines(keepends=True),
                        fromfile=f"a/{record.path}",
                        tofile=f"b/{record.path}",
                        n=diff_context_lines,
                    )
                )

        entries.append(
            DiffEntry(
                seq=record.seq,
                path=record.path,
                tool=record.tool,
                status=record.status,
                restoreable=record.restoreable,
                outcome=record.outcome,
                outcome_reason=record.outcome_reason,
                captured_at=record.captured_at,
                before_sha=record.before_sha,
                after_sha=record.after_sha,
                current_sha=current,
                disposition=disposition,
                unified_diff=unified,
                before_content=before_content if include_content else None,
                current_content=current_content if include_content else None,
                notes=tuple(notes),
            )
        )
        if disposition == DISPOSITION_CONFLICT:
            conflicts.append(record.path)
        elif disposition == DISPOSITION_MISSING:
            missing.append(record.path)
        elif disposition == DISPOSITION_ALREADY_REVERTED:
            reverted.append(record.path)

    return DiffOverlay(
        entries=tuple(entries),
        applied_paths=journal.applied_paths(),
        unknown_paths=journal.unknown_paths(),
        conflict_paths=sorted(conflicts),
        missing_paths=sorted(missing),
        already_reverted_paths=sorted(reverted),
    )
