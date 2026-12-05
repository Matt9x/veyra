"""Recovery MVP: edit-before snapshot, task checkpoint, file-level rollback, resume.

Scope is deliberately narrow (see the productization mandate):

- an edit journal that captures **before** any Veritas edit lands and persists
  atomically, so a crash between the capture and the edit is recoverable;
- a checkpoint that lets task state be rebuilt after a crash;
- file-level rollback that restores exactly what Veritas changed and **never**
  touches pre-existing user work -- the before-content is captured after the user's
  changes are already on disk, so restoring it preserves them by construction;
- resume metadata that lets a continued run avoid re-executing confirmed side
  effects.

Deliberately NOT here: event sourcing, git-based universal rollback, worker
migration, distributed checkpoints, time travel.

Binary content policy
---------------------
A journal target may not be decodable as text: the user's repository is allowed to
contain binary files, and Veritas is allowed to have been pointed at one. Two rules
follow, and both exist because the alternative is a crash during recovery, which is
the worst possible moment to fail:

1. **Never crash on undecodable content.** Every read of a journal target goes
   through :func:`_observe_content`, which reports "exists but cannot be compared"
   instead of raising ``UnicodeDecodeError``. ``capture_before`` always worked this
   way; ``mark_applied`` and ``reconcile`` did not, so a binary target turned a
   recoverable crash into an unrecoverable one.

2. **Never claim a landed-state that was not observed.** When the hashes cannot be
   compared, the outcome is recorded as :data:`OUTCOME_UNKNOWN` with a reason, and it
   is reported in its own bucket. It is *not* folded into "applied" (which would
   assert a side effect completed) and *not* folded into "not applied" (which would
   assert it did not). Deciding what to do with an unknown outcome -- replay, refuse,
   ask -- belongs to the settlement layer, not here.

Recovery is harness machinery, not an agent tool: nothing here is reachable through
the ToolGateway, so it cannot be used to bypass authority, the verifier, or the
oracle.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())


# Sentinel returned in place of a content hash when the file exists but cannot be
# decoded as UTF-8. A string rather than None, because None already means "absent":
# conflating the two is how "we cannot tell" gets silently read as "nothing there".
BINARY_CONTENT_SHA = "BINARY"
OUTCOME_APPLIED = "applied"
OUTCOME_UNKNOWN = "OUTCOME_UNKNOWN"

LEGACY_RECONCILE_ENV = "VERITAS_LEGACY_RECONCILE"


def _legacy_decode_errors_are_fatal() -> bool:
    """Test-only escape hatch: the pre-WP-02a behaviour, where an undecodable journal
    target raised ``UnicodeDecodeError`` out of ``mark_applied``/``reconcile``.

    Exists so the negative control can run against the shipped code path instead of a
    hand-copied "old implementation" that would drift. Never set it in production.
    """
    return os.environ.get(LEGACY_RECONCILE_ENV) == "1"


def _observe_content(target: Path, *, legacy_fatal: bool = False) -> tuple[bool, str | None]:
    """Report what is on disk at ``target``, never raising on binary content.

    Returns ``(exists, sha)`` where ``sha`` is ``None`` when the file is absent,
    :data:`BINARY_CONTENT_SHA` when it exists but is undecodable, and otherwise the
    hash of the *decoded text* (universal newlines). Hashing the decoded text rather
    than the raw bytes is deliberate and load-bearing: on Windows a write_text
    round-trip turns ``\\n`` into ``\\r\\n``, so a byte hash would never match the same
    file read back as text and every no-op would look like an external change.

    ``legacy_fatal=True`` restores the raising behaviour for the negative control only.
    """
    if not target.exists():
        return False, None
    try:
        text = target.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        if legacy_fatal:
            raise
        return True, BINARY_CONTENT_SHA
    return True, hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


@dataclass
class EditRecord:
    seq: int
    path: str
    tool: str
    # content before the edit; None means the file did not exist yet
    before_content: str | None
    before_sha: str | None
    # None until the edit is confirmed applied; the hash lets resume distinguish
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
    restored: list[str]
    deleted_created: list[str]
    already_matching: list[str]
    missing_workspace_file: list[str]
    # paths where the file changed after Veritas's last write: someone else (the
    # user, almost certainly) edited it during or after the run. Rollback MUST NOT
    # touch these -- overwriting them is data loss.
    external_change_conflicts: list[str] = field(default_factory=list)

    @property
    def fully_reverted(self) -> bool:
        return not self.missing_workspace_file and not self.external_change_conflicts


class RecoveryError(RuntimeError):
    pass


class EditJournal:
    """Write-ahead journal of Veritas edits, persisted atomically per record.

    The journal file is the crash surface: every ``capture_before`` writes the whole
    journal through a temp file + atomic rename, so a crash mid-edit leaves either
    the previous journal or the new one, never a torn one.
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

        All hashes are over the *decoded text* (universal newlines), never raw
        bytes: on Windows a write_text round-trip turns \n into \r\n, so a hash
        over raw bytes would never match the same file read back as text and every
        no-op would look like an external change.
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

        ``status`` records that the tool reported success; ``outcome`` records whether
        that report could be *verified* here. They are separate on purpose: a binary
        target cannot be verified by hash, and calling that "applied" would trade a
        crash for a silent false claim.
        """
        legacy_fatal = _legacy_decode_errors_are_fatal()
        for relative in paths:
            target = workspace / relative
            _, after_sha = _observe_content(target, legacy_fatal=legacy_fatal)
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

    def reconcile(self, workspace: Path) -> dict:
        """After a crash, classify captured-but-unconfirmed edits by inspecting disk.

        A file whose content differs from the recorded before-content has the edit
        in it (the tool ran; only the confirmation was lost). Nothing is re-executed.

        Returns three buckets. ``outcome_unknown`` is not a convenience: an edit whose
        landed-state cannot be decided must be visible to whoever decides whether to
        replay a side effect, and it must not be counted as either applied or not.
        """
        reconciled: dict[str, list[str]] = {"applied": [], "not_applied": [], "outcome_unknown": []}
        legacy_fatal = _legacy_decode_errors_are_fatal()
        for record in self._records:
            if record.status == "applied":
                continue
            target = workspace / record.path
            exists, current_sha = _observe_content(target, legacy_fatal=legacy_fatal)

            # Checked before the current content: without a decodable before-content there
            # is no baseline, so nothing on disk can decide the question either way.
            if not record.restoreable:
                record.outcome = OUTCOME_UNKNOWN
                record.outcome_reason = (
                    "no decodable before-content was captured, so there is no baseline to compare against"
                )
                reconciled["outcome_unknown"].append(record.path)
                continue

            if exists and current_sha == BINARY_CONTENT_SHA:
                # The content cannot be read, so it cannot be compared. The record stays
                # "captured": marking it applied would assert an unobserved fact.
                record.outcome = OUTCOME_UNKNOWN
                record.outcome_reason = (
                    "the file exists but is not decodable as text, so the landed-state cannot be decided"
                )
                reconciled["outcome_unknown"].append(record.path)
                continue

            if current_sha != record.before_sha:
                record.status = "applied"
                record.after_sha = current_sha
                record.outcome = OUTCOME_APPLIED
                record.outcome_reason = None
                reconciled["applied"].append(record.path)
            else:
                reconciled["not_applied"].append(record.path)
        self._persist()
        return reconciled

    # -- queries and rollback --------------------------------------------------

    def entries(self) -> list[EditRecord]:
        return list(self._records)

    def applied_paths(self) -> list[str]:
        return [record.path for record in self._records if record.status == "applied"]

    def unknown_paths(self) -> list[str]:
        """Paths whose landed-state could not be decided.

        Deliberately excluded from :meth:`applied_paths`: the resume contract treats
        that set as "a completed side effect, do not re-execute", which is exactly the
        claim an unknown outcome is not allowed to make.
        """
        return [record.path for record in self._records if record.outcome == OUTCOME_UNKNOWN]

    def rollback(self, workspace: Path) -> RollbackReport:
        """Restore every applied edit to its before-content, newest first.

        Safety rule, per path, decided by hash:

        - current == after_sha   -> the file still holds exactly what Veritas last
          wrote: safe to roll back.
        - current == before_sha  -> already reverted (or never applied): no-op.
        - anything else          -> EXTERNAL_CHANGE_CONFLICT: the file was modified
          after Veritas's last write. Preserve it untouched. Older records for the
          same path are skipped too -- rolling them back would overwrite the newer
          external work.

        Restoring before-content preserves pre-existing user work by construction:
        the before-content was captured *after* the user's changes were already on
        disk, so it contains them.
        """
        report = RollbackReport(restored=[], deleted_created=[], already_matching=[], missing_workspace_file=[])
        conflicting_paths: set[str] = set()

        # Same observation rule as everywhere else in this module. Never fatal: a binary
        # target must end up in external_change_conflicts, not in a traceback.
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
                # Veritas created the file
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


@dataclass
class Checkpoint:
    run_id: str
    task_id: str
    phase: str
    saved_at: str
    tool_calls: int
    model_requests: int
    journal_digest: str | None
    files_touched: list[str]

    def to_json(self) -> dict:
        return self.__dict__.copy()


def write_checkpoint(path: Path, *, run_id: str, task_id: str, phase: str, tool_calls: int, model_requests: int, files_touched: list[str], journal: EditJournal | None = None) -> Checkpoint:
    journal_digest = None
    if journal is not None and journal.path.exists():
        journal_digest = hashlib.sha256(journal.path.read_bytes()).hexdigest()[:16]
    checkpoint = Checkpoint(
        run_id=run_id,
        task_id=task_id,
        phase=phase,
        saved_at=_now(),
        tool_calls=tool_calls,
        model_requests=model_requests,
        journal_digest=journal_digest,
        files_touched=list(files_touched),
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temp_name = tempfile.mkstemp(dir=str(path.parent), suffix=".tmp")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as out:
            out.write(json.dumps(checkpoint.to_json(), ensure_ascii=False, indent=1))
            out.flush()
            os.fsync(out.fileno())
        os.replace(temp_name, path)
    except BaseException:
        if os.path.exists(temp_name):
            os.unlink(temp_name)
        raise
    return checkpoint


def read_checkpoint(path: Path) -> Checkpoint:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    return Checkpoint(**raw)


# --- WP-08c: the §6.5 recovery algorithm -------------------------------------
#
# A crashed run leaves three kinds of truth behind: rows in the store that say
# what was INTENDED and AUTHORISED, files on disk that say what actually
# HAPPENED, and nothing at all that says which is which. Recovery is the job of
# re-deriving the second from the first -- by looking at the disk (journal
# reconcile, probes), never by re-executing anything.
#
# The one absolute rule, inherited from the settlement layer: an effect nobody
# can prove landed is OUTCOME_UNKNOWN and belongs to a human. "Recover" never
# means "run it again and hope".


RECOVERY_REPORT_SCHEMA = "veritas.recovery-report/v1"
# The error_class a replay-carrying tool call is refused with when the prior
# segment left the same request unprovable. A distinct class, not a generic
# DENIED: "the authority refused" and "a human must decide first" are different
# facts, and the audit stream has to be able to tell them apart.
RECOVERY_PENDING_HUMAN = "RECOVERY_PENDING_HUMAN"

# Phases that need no recovery: the run reached a decision. WAITING_FOR_INPUT is
# deliberately absent -- a task paused for an answer is unfinished exactly as a
# crashed one is, and its continuation goes through the same algorithm.
RECOVERY_TERMINAL_PHASES = ("DONE", "BLOCKED", "STOPPED")


class RecoveryBlocked(RecoveryError):
    """Recovery refused, with the reason on the record.

    A live lease held by another owner is the canonical case: two writers on one
    run is the single-writer guarantee dying, so recovery stops instead of
    proceeding and lets the caller (a human, via an explicit resume) decide.
    """

    def __init__(self, reason: str, detail: str) -> None:
        super().__init__(f"{reason}: {detail}")
        self.reason = reason
        self.detail = detail


def find_unfinished_run(store, task_id: str, *, exclude_run_id: str | None = None) -> dict | None:
    """The most recent run of ``task_id`` that never reached a terminal phase.

    Read-only: recovery never writes history, it reads it. ``exclude_run_id``
    exists for the wiring that has just created the continuation run and must
    not find itself. Returns ``None`` when every prior run finished, or when
    there are none -- "no prior work" and "all prior work finished" are the
    same fact from this door.
    """
    rows = store.connection.execute(
        "SELECT run_id, state_json, created_at FROM runs WHERE task_id = ? ORDER BY created_at, run_id",
        (task_id,),
    ).fetchall()
    unfinished: dict | None = None
    for row in rows:
        if exclude_run_id is not None and row["run_id"] == exclude_run_id:
            continue
        try:
            state = json.loads(row["state_json"])
        except (TypeError, ValueError):
            continue
        if str(state.get("phase") or "") in RECOVERY_TERMINAL_PHASES:
            continue
        unfinished = {"run_id": row["run_id"], "created_at": row["created_at"], "state": state}
    return unfinished


def _settlement_from_row(row) -> "object":
    """Rebuild a settlement from its durable row -- the restart's whole job."""
    from .settlement import EffectClass, SettlementState, ToolSettlement

    state = SettlementState(row["state"])
    settlement = ToolSettlement(
        invocation_id=row["invocation_id"],
        tool=row["tool"],
        effect_class=EffectClass(row["effect_class"]),
        args_digest=row["args_digest"] or "",
        state=state,
        authorization_decision=row["authorization_decision"],
        executed=state in (SettlementState.EXECUTING, SettlementState.SETTLED, SettlementState.AWAITING_HUMAN),
        outcome=row["outcome"],
        outcome_reason=row["outcome_reason"],
    )
    return settlement


def settle_unsettled(store, prior_run_id: str, *, workspace: Path, journal: EditJournal | None = None, probes: dict | None = None) -> list[dict]:
    """Decide every invocation the crashed segment left unsettled, by observation.

    Per class, from the settlement policy and no further:

    - ``RECONCILABLE_WRITE`` -> reconcile by hash through the journal. The
      journal's buckets are attributed to the unsettled write rows only when the
      attribution is unambiguous (same count, no unknowns); anything else stays
      OUTCOME_UNKNOWN rather than being guessed onto a row.
    - ``IDEMPOTENT_COMMAND`` -> the supplied probe decides, or OUTCOME_UNKNOWN
      when no probe exists. Recovery never runs a probe itself: the probe
      belongs to whoever re-opens the run and knows what "landed" means here.
    - ``NON_IDEMPOTENT_COMMAND`` / ``UNKNOWN`` -> OUTCOME_UNKNOWN, requires a
      human, and the request goes on the replay guard. Re-running it is the
      duplicate side effect this whole layer exists to prevent.
    - ``PURE_READ`` -> ``not_applied``: no external effect exists to recover.

    A row still ``INTENT_RECORDED`` never started executing, so it gets no new
    settlement at all -- the lifecycle does not allow settling a call that never
    ran, and no effect was possible anyway. ``DENIED`` and ``AWAITING_HUMAN``
    are already terminal and are left exactly as they are.

    Every decided row is persisted back through the store's own upsert, so the
    report and the durable rows cannot disagree.
    """
    from .settlement import (
        SETTLEMENT_APPLIED,
        SETTLEMENT_NOT_APPLIED,
        SETTLEMENT_OUTCOME_UNKNOWN,
        EffectClass,
        interpret_probe,
    )

    rows = store.tool_invocations(prior_run_id)
    decisions: list[dict] = []

    write_rows = [row for row in rows if row["state"] == "EXECUTING" and row["effect_class"] == EffectClass.RECONCILABLE_WRITE.value]
    write_outcome: tuple[str, str] | None = None
    buckets: dict[str, list[str]] | None = None
    if write_rows and journal is not None:
        if not journal.entries() and journal.path.exists():
            journal.load()
        buckets = journal.reconcile(workspace)
        unknowns = len(buckets["outcome_unknown"])
        applied = len(buckets["applied"])
        not_applied = len(buckets["not_applied"])
        if unknowns:
            write_outcome = (
                SETTLEMENT_OUTCOME_UNKNOWN,
                "the journal could not decide some target's landed-state, so the attribution is not proven",
            )
        elif applied == len(write_rows) and applied > 0:
            write_outcome = (SETTLEMENT_APPLIED, "the journal's hash comparison found the edit on disk")
        elif not_applied == len(write_rows) and applied == 0 and not_applied > 0:
            write_outcome = (
                SETTLEMENT_NOT_APPLIED,
                "the journal's hash comparison found no target changed: execution never reached the content",
            )
        else:
            write_outcome = (
                SETTLEMENT_OUTCOME_UNKNOWN,
                "the journal's buckets do not attribute one-to-one to the unsettled writes, so the attribution is ambiguous",
            )
    elif write_rows:
        write_outcome = (SETTLEMENT_OUTCOME_UNKNOWN, "no edit journal was available, so the landed-state cannot be compared")

    for row in rows:
        state = row["state"]
        if state in ("SETTLED", "DENIED"):
            continue
        if state == "AWAITING_HUMAN":
            decisions.append({
                "invocation_id": row["invocation_id"],
                "tool": row["tool"],
                "effect_class": row["effect_class"],
                "outcome": SETTLEMENT_OUTCOME_UNKNOWN,
                "reason": row["outcome_reason"] or "already awaiting a human decision when the segment died",
                "requires_human": True,
                "replay_refused": True,
                "persisted": False,
            })
            continue
        if state == "INTENT_RECORDED":
            # Execution never started: no effect was possible, and the lifecycle
            # does not settle a call that never ran. The row stays as it is --
            # which IS the durable answer.
            decisions.append({
                "invocation_id": row["invocation_id"],
                "tool": row["tool"],
                "effect_class": row["effect_class"],
                "outcome": SETTLEMENT_NOT_APPLIED,
                "reason": "crash before execution started: no effect was possible, nothing to recover",
                "requires_human": False,
                "replay_refused": False,
                "persisted": False,
            })
            continue

        # state == EXECUTING from here: the effect may or may not have happened.
        effect_class = EffectClass(row["effect_class"])
        settlement = _settlement_from_row(row)
        if effect_class is EffectClass.PURE_READ:
            outcome, reason = SETTLEMENT_NOT_APPLIED, "pure read: no external effect exists to recover"
            requires_human = False
            replay_refused = False
        elif effect_class is EffectClass.RECONCILABLE_WRITE:
            assert write_outcome is not None
            outcome, reason = write_outcome
            requires_human = outcome == SETTLEMENT_OUTCOME_UNKNOWN
            replay_refused = requires_human
        elif effect_class is EffectClass.IDEMPOTENT_COMMAND:
            probe = (probes or {}).get(row["invocation_id"])
            if probe is None:
                outcome = SETTLEMENT_OUTCOME_UNKNOWN
                reason = "no probe was supplied for this command, so its landed-state is unobserved"
                requires_human = True
                replay_refused = True
            else:
                settled = interpret_probe(settlement, probe)
                outcome = settled.outcome or SETTLEMENT_OUTCOME_UNKNOWN
                reason = "decided by the post-run probe"
                requires_human = outcome == SETTLEMENT_OUTCOME_UNKNOWN
                replay_refused = requires_human
        else:
            # NON_IDEMPOTENT_COMMAND and UNKNOWN: the negative control's case.
            outcome = SETTLEMENT_OUTCOME_UNKNOWN
            reason = (
                "the effect class forbids automatic replay and no probe can prove a "
                "one-shot command's landed-state: a human decides"
            )
            requires_human = True
            replay_refused = True

        settlement.record_settlement(outcome, reason=reason)
        store.record_tool_invocation(prior_run_id, settlement, correlation_id=row["correlation_id"] or "")
        decisions.append({
            "invocation_id": row["invocation_id"],
            "tool": row["tool"],
            "effect_class": row["effect_class"],
            "outcome": outcome,
            "reason": reason,
            "requires_human": requires_human,
            "replay_refused": replay_refused,
            "persisted": True,
        })
    return decisions


def build_recovery_report(
    store,
    task_id: str,
    *,
    prior_run_id: str,
    workspace: Path,
    journal: EditJournal | None = None,
    probes: dict | None = None,
    lease_manager=None,
    owner: str | None = None,
) -> dict:
    """Assemble the §6.5 RECOVERY_REPORT for one continuation segment.

    Everything here is observation: rows are read and (through
    :func:`settle_unsettled`) re-settled, the disk is compared against the
    journal, counters are re-derived from the durable stream. Nothing is
    re-executed, and the report says so.
    """
    from .settlement import SETTLEMENT_OUTCOME_UNKNOWN, EffectClass

    # The lease first: taking it is the act that makes this process the single
    # writer. A live lease held by someone else stops recovery here.
    lease_decision: dict
    if lease_manager is not None:
        from .lease import CODE_LOST, StaleLease

        try:
            decision = lease_manager.acquire(prior_run_id, owner or f"pid-{os.getpid()}")
            lease_decision = {"code": decision.code, "granted": decision.lease is not None, "reason": decision.reason}
        except StaleLease as stale:
            raise RecoveryBlocked(
                "LEASE_REFUSED",
                f"a live lease on run {prior_run_id} is held by {stale.holder} until {stale.expires_at}: "
                "recovery proceeds only when the holder is gone or the lease has expired",
            ) from stale
        else:
            if not decision.lease and decision.code == CODE_LOST:
                raise RecoveryBlocked(
                    "LEASE_REFUSED",
                    f"the lease on run {prior_run_id} was lost but has not expired: "
                    "loss is noticed at heartbeat timeout, takeover waits for expiry",
                )
    else:
        lease_decision = {"code": "NOT_REQUESTED", "granted": None, "reason": "no lease manager was supplied"}

    prior_row = store.connection.execute(
        "SELECT state_json, created_at FROM runs WHERE run_id = ?",
        (prior_run_id,),
    ).fetchone()
    prior_state = json.loads(prior_row["state_json"]) if prior_row is not None else {}

    decisions = settle_unsettled(
        store, prior_run_id, workspace=workspace, journal=journal, probes=probes
    )
    requires_human = [item["invocation_id"] for item in decisions if item["requires_human"]]
    # The replay guard: requests whose prior execution nobody could prove. The
    # continuation segment refuses to re-execute them -- that is the negative
    # control's rule, enforced at the door instead of promised in a comment.
    replay_guard = sorted({
        row["args_digest"]
        for row in store.tool_invocations(prior_run_id)
        if row["args_digest"]
        and row["effect_class"] in (EffectClass.IDEMPOTENT_COMMAND.value, EffectClass.NON_IDEMPOTENT_COMMAND.value, EffectClass.UNKNOWN.value)
        and row["outcome"] in (SETTLEMENT_OUTCOME_UNKNOWN, None)
        and row["state"] in ("AWAITING_HUMAN", "EXECUTING")
    })

    # Rebuilt ledgers, from the durable stream only.
    typed_events = []
    try:
        typed_events = store.typed_events(prior_run_id)
    except Exception:  # noqa: BLE001 -- a store without typed rows has an empty ledger
        typed_events = []
    read_only_tools = {"read_file", "search", "list_files", "git_status", "git_diff"}
    streak = 0
    for event in reversed(typed_events):
        if event["kind"] != "TOOL_SETTLED":
            continue
        if event["payload"].get("tool") in read_only_tools and event["payload"].get("outcome") == "applied":
            streak += 1
        else:
            break
    last_verification_seq = 0
    debt = 0
    for event in typed_events:
        if event["kind"] == "VERIFICATION_FINISHED":
            last_verification_seq = event["sequence"]
            debt = 0
        elif event["kind"] == "TOOL_SETTLED" and event["sequence"] > last_verification_seq:
            if event["payload"].get("effect_class") in (
                EffectClass.RECONCILABLE_WRITE.value,
                EffectClass.IDEMPOTENT_COMMAND.value,
                EffectClass.NON_IDEMPOTENT_COMMAND.value,
                EffectClass.UNKNOWN.value,
            ):
                debt += 1
    last_failure = None
    for event in reversed(typed_events):
        if event["kind"] == "TOOL_SETTLED" and event["payload"].get("outcome") not in ("applied", None):
            last_failure = {
                "tool": event["payload"].get("tool"),
                "outcome": event["payload"].get("outcome"),
                "sequence": event["sequence"],
            }
            break

    return {
        "schema": RECOVERY_REPORT_SCHEMA,
        "task_id": task_id,
        "prior_run_id": prior_run_id,
        "prior_phase": str(prior_state.get("phase") or "UNKNOWN"),
        "prior_budget": {
            "tool_calls": int(prior_state.get("tool_calls") or 0),
            "model_requests": int(prior_state.get("model_requests") or 0),
            "files_touched": list(prior_state.get("files_touched") or []),
        },
        "lease": lease_decision,
        "unsettled": decisions,
        "requires_human": requires_human,
        "replay_guard": replay_guard,
        "rebuilt": {
            "read_only_streak": streak,
            "verification_debt_events": debt,
            "last_failure": last_failure,
        },
        "new_segment": "requires_explicit_resume",
        "replay_policy": "no_blind_replay",
    }


def write_recovery_report(path: Path, report: dict) -> None:
    """Persist a RECOVERY_REPORT atomically -- the same durability as a checkpoint."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temp_name = tempfile.mkstemp(dir=str(path.parent), suffix=".tmp")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as out:
            out.write(json.dumps(report, ensure_ascii=False, indent=1, sort_keys=True))
            out.flush()
            os.fsync(out.fileno())
        os.replace(temp_name, path)
    except BaseException:
        if os.path.exists(temp_name):
            os.unlink(temp_name)
        raise
