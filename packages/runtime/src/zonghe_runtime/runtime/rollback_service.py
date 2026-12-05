"""DD3 — the rollback service: the journal's three-way rule, surfaced, never downgraded.

The journal (`edit_journal.py`, Core's mirror) owns the semantics; this module is the product
surface's call site and its contract is the preflight §1.1 obligations, restated as return data:

- `external_change_conflicts` arrive in the report and are surfaced **loudly** in
  `conflict` — never folded into a success count, never silently skipped;
- `already_matching` is an idempotent no-op and **is not an error** — the bridge returns 200
  with the report and the UI renders it neutral;
- `unknown_paths()` is an honest gap — surfaced as `unknown_paths`, never hidden;
- the caller asks for **one path** (v1's "回滚一项"): the journal rolls back every applied edit,
  this service records what the full rollback did, and the single-path selection is a **filter on
  the report**, never a second rollback implementation. A second implementation of the three-way
  rule would be exactly the drift the mirror exists to prevent.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from .edit_journal import EditJournal, RollbackReport


@dataclass(frozen=True)
class RollbackOutcome:
    """The full report plus the projection the UI asked for. Both, never one re-derived."""

    task_path: str | None
    full_report: RollbackReport
    #: What happened to the one requested path (empty when it was not part of the journal's
    #: applied set — the honest answer, not an invented success).
    touched_requested: bool
    unknown_paths: tuple[str, ...] = field(default_factory=tuple)

    def to_json(self) -> dict:
        report = self.full_report
        return {
            "requested_path": self.task_path,
            "touched_requested": self.touched_requested,
            "fully_reverted": report.fully_reverted,
            "restored": list(report.restored),
            "deleted_created": list(report.deleted_created),
            "already_matching": list(report.already_matching),
            "missing_workspace_file": list(report.missing_workspace_file),
            "external_change_conflicts": list(report.external_change_conflicts),
            "unknown_paths": list(self.unknown_paths),
            # The UI's loud-conflict contract, as data: a conflict is never a success bucket.
            "conflict": bool(report.external_change_conflicts),
        }


def rollback_one(
    workspace: Path, journal: EditJournal, requested_path: str | None = None
) -> RollbackOutcome:
    """Roll back via the journal's own `rollback`, then project onto the requested path.

    `requested_path=None` rolls everything back and reports the whole thing; with a path, the
    outcome says whether **that** path was touched and by which bucket — the report is the
    journal's, the projection is honest about what the full pass did to the one file.

    `load()` runs here so a caller holding a fresh handle over the journal file — the bridge's
    routes do exactly that, because the session that wrote the file closes with its run —
    operates on the file's records, not on an empty memory.
    """
    journal.load()
    report = journal.rollback(workspace)
    touched = False
    if requested_path is None:
        touched = bool(
            report.restored
            or report.deleted_created
            or report.already_matching
            or report.missing_workspace_file
            or report.external_change_conflicts
        )
    else:
        normalized = requested_path.replace("\\", "/")
        touched = (
            normalized in report.restored
            or normalized in report.deleted_created
            or normalized in report.already_matching
            or normalized in report.missing_workspace_file
            or normalized in report.external_change_conflicts
        )
    return RollbackOutcome(
        task_path=requested_path,
        full_report=report,
        touched_requested=touched,
        unknown_paths=tuple(journal.unknown_paths()),
    )
