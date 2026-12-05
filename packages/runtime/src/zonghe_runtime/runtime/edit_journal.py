"""DD3 — the Runtime's edit journal: a **format-compatible mirror** of Core's.

**Why a mirror and not an import.** `DI-N2` (`tests/structural/test_di0_desktop_boundary.py`)
forbids every production Runtime module from importing Core's Python package: Core is reached only
through the ZR-ABI subprocess boundary, and the journal is Core's crash-recovery machinery
(`veritas/recovery.py::EditJournal`) written by Core's **own runner** around its own writes. The
Runtime's dispatch path (`broker.py`) never runs inside Core, so the mirror is the only way the
Runtime can keep the same durable record in the same format beside its own effects.

**Why a mirror can be trusted at all.** The semantics below are transcribed from Core HEAD, and the
differential controls in `tests/contract/test_dd3_edit_journal.py` run **both** implementations —
this one and Core's real `EditJournal`, imported in the test process only — over the same scripted
scenarios (capture/apply, rollback's three-way rule, conflict skipping, created-file deletion,
idempotent second rollback, missing workspace file) and assert the records and the rollback report
match field for field. A drift between the two is a test failure, not a silent divergence; that is
what makes "mirror" an implementation strategy rather than a hope.

**Format compatibility is the contract.** The journal file is a JSON list of records with exactly
Core's fields (`seq`/`path`/`tool`/`before_content`/`before_sha`/`after_sha`/`status`/
`restoreable`/`outcome`/`outcome_reason`/`captured_at`), so the same file is loadable by Core's
own `EditJournal.load()` — asserted by the differential test loading the Runtime-written file back
through Core's class. A consumer may read either.

**Hash discipline (Core's, verbatim).** Every hash is over the *decoded text* with universal
newlines, never raw bytes: on Windows a `write_text` round-trip turns `\n` into `\r\n`, so a
byte hash would never match the same file read back as text and every no-op would look like an
external change. Undecodable content is `BINARY`, never an exception: a journal that crashes on
the user's binary files is a journal the user's repository can break.

**What this module deliberately does not do.** It does not decide rollback policy, render UI, or
touch the wire: those belong to the diff overlay, the bridge surface, and the consumer. The class
is Core's data plane, mirrored — nothing else.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

#: Where this vocabulary was read. Recorded so the mirror is checkable rather than asserted; the
#: differential controls re-read Core at this pin and fail the build if the source moved.
CORE_PIN: str = "69689ca"
CORE_SOURCE: str = "src/veritas/recovery.py"

#: Sentinel returned in place of a content hash when the file exists but cannot be decoded as
#: UTF-8. A string rather than None, because None already means "absent": conflating the two is
#: how "we cannot tell" gets silently read as "nothing there". Core's word, verbatim.
BINARY_CONTENT_SHA = "BINARY"
OUTCOME_APPLIED = "applied"
OUTCOME_UNKNOWN = "OUTCOME_UNKNOWN"


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())


def _observe_content(target: Path) -> tuple[bool, str | None]:
    """Report what is on disk at `target`, never raising on binary content.

    Returns `(exists, sha)` where `sha` is `None` when the file is absent,
    `BINARY_CONTENT_SHA` when it exists but is undecodable, and otherwise the hash of the
    *decoded text* (universal newlines). Transcribed from Core's `_observe_content`.
    """
    if not target.exists():
        return False, None
    try:
        text = target.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return True, BINARY_CONTENT_SHA
    return True, hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


@dataclass
class EditRecord:
    """One journaled edit. Field-for-field Core's `EditRecord` — the JSON contract."""

    seq: int
    path: str
    tool: str
    # content before the edit; None means the file did not exist yet
    before_content: str | None
    before_sha: str | None
    # None until the edit is confirmed applied; the hash lets a resume distinguish
    # "landed" from "never happened" without re-executing anything
    after_sha: str | None = None
    status: str = "captured"  # captured -> applied
    # False when the file could not be decoded as text: rollback cannot restore it,
    # so it is always treated as a conflict (preserve, never overwrite)
    restoreable: bool = True
    # "applied" only when the resulting content was actually compared by hash.
    # OUTCOME_UNKNOWN means the comparison was impossible -- never a passing grade.
    outcome: str | None = None
    outcome_reason: str | None = None
    captured_at: str = field(default_factory=_now)

    def to_json(self) -> dict:
        return self.__dict__.copy()


@dataclass
class RollbackReport:
    """Core's `RollbackReport`, field for field. The UI presents these; it does not re-sort them."""

    restored: list[str]
    deleted_created: list[str]
    already_matching: list[str]
    missing_workspace_file: list[str]
    # paths where the file changed after the last write: someone else (the user, almost
    # certainly) edited it during or after the run. Rollback MUST NOT touch these --
    # overwriting them is data loss.
    external_change_conflicts: list[str] = field(default_factory=list)

    @property
    def fully_reverted(self) -> bool:
        return not self.missing_workspace_file and not self.external_change_conflicts


class EditJournal:
    """Write-ahead journal of edits, persisted atomically per record.

    The journal file is the crash surface: every `capture_before` writes the whole journal
    through a temp file + atomic rename, so a crash mid-edit leaves either the previous journal
    or the new one, never a torn one.
    """

    def __init__(self, path: Path):
        self.path = Path(path)
        self._records: list[EditRecord] = []

    # -- persistence ----------------------------------------------------------

    def load(self) -> int:
        """Rebuild from disk (crash recovery). Returns the number of records."""
        self._records = []
        if not self.path.exists():
            return 0
        raw = json.loads(self.path.read_text(encoding="utf-8"))
        for item in raw:
            self._records.append(EditRecord(**item))
        return len(self._records)

    def _persist(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps([r.to_json() for r in self._records], ensure_ascii=False, indent=1)
        handle, temp_name = tempfile.mkstemp(dir=str(self.path.parent), suffix=".tmp")
        try:
            with os.fdopen(handle, "w", encoding="utf-8") as handle_out:
                handle_out.write(payload)
                handle_out.flush()
                os.fsync(handle_out.fileno())
            os.replace(temp_name, self.path)
        except BaseException:
            if os.path.exists(temp_name):
                os.unlink(temp_name)
            raise

    # -- journaling -----------------------------------------------------------

    def capture_before(self, workspace: Path, paths: list[str], tool: str) -> list[EditRecord]:
        """Capture before-content for paths BEFORE the edit lands, and persist.

        All hashes are over the *decoded text* (universal newlines), never raw bytes.
        """
        records = []
        for relative in paths:
            target = workspace / relative
            restoreable = True
            before = None
            before_sha = None
            if target.exists():
                try:
                    before = target.read_text(encoding="utf-8")
                    before_sha = hashlib.sha256(before.encode("utf-8")).hexdigest()[:16]
                except UnicodeDecodeError:
                    # binary content: there is nothing safe to restore, so the file
                    # is permanently conflict-preserved
                    restoreable = False
            record = EditRecord(
                seq=len(self._records),
                path=relative,
                tool=tool,
                before_content=before,
                before_sha=before_sha,
                restoreable=restoreable,
            )
            self._records.append(record)
            records.append(record)
        self._persist()
        return records

    def mark_applied(self, workspace: Path, paths: list[str]) -> None:
        """Confirm that the edit landed, by hash -- no re-execution, no guessing.

        `status` records that the tool reported success; `outcome` records whether that report
        could be *verified* here. They are separate on purpose.
        """
        for relative in paths:
            target = workspace / relative
            _, after_sha = _observe_content(target)
            for record in reversed(self._records):
                if record.path == relative and record.status == "captured":
                    record.status = "applied"
                    record.after_sha = after_sha
                    if not record.restoreable:
                        record.outcome = OUTCOME_UNKNOWN
                        record.outcome_reason = (
                            "the file was already undecodable when it was captured, so no before-hash "
                            "exists to confirm the edit against"
                        )
                    elif after_sha == BINARY_CONTENT_SHA:
                        record.outcome = OUTCOME_UNKNOWN
                        record.outcome_reason = (
                            "the file exists but is not decodable as text, so the resulting content "
                            "cannot be compared"
                        )
                    else:
                        record.outcome = OUTCOME_APPLIED
                        record.outcome_reason = None
                    break
        self._persist()

    # -- queries and rollback --------------------------------------------------

    def entries(self) -> list[EditRecord]:
        return list(self._records)

    def applied_paths(self) -> list[str]:
        return [record.path for record in self._records if record.status == "applied"]

    def unknown_paths(self) -> list[str]:
        """Paths whose landed-state could not be decided.

        Deliberately excluded from `applied_paths`: that set means "a completed side effect, do
        not re-execute", which is exactly the claim an unknown outcome is not allowed to make.
        """
        return [record.path for record in self._records if record.outcome == OUTCOME_UNKNOWN]

    def rollback(self, workspace: Path) -> RollbackReport:
        """Restore every applied edit to its before-content, newest first.

        The three-way rule, per path, decided by hash (Core's docstring, kept verbatim in
        meaning):

        - current == after_sha   -> the file still holds exactly what was last written: safe
          to roll back.
        - current == before_sha  -> already reverted (or never applied): no-op.
        - anything else          -> EXTERNAL_CHANGE_CONFLICT: the file was modified after the
          last write. Preserve it untouched. Older records for the same path are skipped too --
          rolling them back would overwrite the newer external work.
        """
        report = RollbackReport(
            restored=[], deleted_created=[], already_matching=[], missing_workspace_file=[]
        )
        conflicting_paths: set[str] = set()

        def current_sha(target: Path) -> str | None:
            return _observe_content(target)[1]

        for record in reversed(self._records):
            if record.status != "applied":
                continue
            if record.path in conflicting_paths:
                # a newer record for this path already hit an external change; an
                # older rollback would overwrite that newer work
                continue
            target = workspace / record.path
            current = current_sha(target)

            if not record.restoreable:
                conflicting_paths.add(record.path)
                report.external_change_conflicts.append(record.path)
                continue

            if record.before_content is None:
                # the run created the file
                if current is None:
                    report.already_matching.append(record.path)
                    continue
                if record.after_sha is not None and current != record.after_sha:
                    conflicting_paths.add(record.path)
                    report.external_change_conflicts.append(record.path)
                    continue
                target.unlink()
                report.deleted_created.append(record.path)
                continue

            if current is None:
                report.missing_workspace_file.append(record.path)
                continue
            if record.after_sha is not None and current == record.after_sha:
                target.write_text(record.before_content, encoding="utf-8")
                report.restored.append(record.path)
                continue
            if record.before_sha is not None and current == record.before_sha:
                report.already_matching.append(record.path)
                continue
            conflicting_paths.add(record.path)
            report.external_change_conflicts.append(record.path)
        return report
