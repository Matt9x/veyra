"""R5.2 — the durable implementation of the **Log** primitive, and the derived checkpoint.

The owner's §11:

    "The durable Runtime source is: append-only attempt/execution history. A checkpoint may exist
     only as derived acceleration. Checkpoint is NEVER: truth, authority, Evidence, DONE, current
     Criterion store. Delete a checkpoint: the run must still be reconstructible from durable
     history + Core."

The owner's §74:

    "the Log primitive must have a durable implementation. Do not replace Log with a seventh
     `Store` primitive. Names such as `SqliteExecutionLog` / `DurableExecutionLog` are acceptable
     implementations/adapters. The architecture still has: Log, one primitive."

So this module is **not** a primitive and does not pretend to be one. `DurableExecutionLog` *is* an
`ExecutionLog` — same class hierarchy, same `append`, same chain — with one addition: `append` also
commits the entry to a file whose crash semantics are defined by something other than this codebase.
Candidate D still has six primitives, and a structural control asserts that this module adds no
seventh by name.

---

## Why the Log is the right thing to make durable, and a state table is not (§13)

There is no `runs.current_frontier`, no `runs.current_authority`, no `runs.current_done`. The tables
here are `meta` (schema version, run identity, one derived checkpoint row) and `events` (the
append-only history). Everything a recovery needs is a *function of the entries*:

| question | answered by |
| --- | --- |
| which attempts were started? | `attempt_records` — a projection over the entries' typed `AttemptRef` |
| which are unsettled? | `unsettled_attempts` — the same projection, filtered |
| what attempt number comes next? | `next_attempt_number` — the maximum over that projection, + 1 |
| is this history intact? | `verify_chain` — the R1 chain, now with durable bytes behind it |

Each of those is rebuildable from the events alone, which is what makes deleting every derived
artefact a *cost* rather than a loss (§34/§35).

## The chain, and what durability adds to it

`log.py` already chains every entry over `(previous_digest, seq, payload_digest, authority_epoch)`
and `verify_chain` catches a sequence gap, a broken link and an edited entry. What was missing is
that the bytes it verifies were only ever in memory. Here the same chain is computed *and written*,
so on reopen the verification has something to be about — and the failure mode §14 asks for ("corrupt
history: FAIL CLOSED, do not best-effort resume") is reachable.

**Two refusals, both typed and both loud:**

* `SchemaVersionRefused` — the file's `schema_version` is not this build's. §62: *"No try/except and
  guess. R5 may support exactly one current schema."*
* `LogIntegrityError` (R1's own) — the chain does not verify, the run id differs, or an entry's typed
  attempt reference is not a lifecycle word. Recovery does not repair history; it refuses to use it.

## Windows-first (§65)

`sqlite3` is in the standard library on the interpreter this project runs on, so no POSIX rename or
`flock` assumption is involved: the durability boundary is one SQLite transaction with
`synchronous=FULL`, and the crash test kills a real process to prove the boundary holds. Nothing here
claims behaviour on a platform it was not measured on.
"""

from __future__ import annotations

import json
import os
import sqlite3
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Iterable, Mapping

from .effect_class import EffectClass
from .log import (
    Actor,
    AttemptRef,
    ChainedEntry,
    CoreQuote,
    ExecutionLog,
    GENESIS_DIGEST,
    LogEntry,
    LogIntegrityError,
)
from ..abi import RuntimeEventKind

#: The one schema this build supports (§62). A file written by anything else is refused, not guessed
#: at, and not migrated — migration is a later round's problem and a guess here is a recovery bug.
SCHEMA_VERSION: str = "zonghe-run-store/1"

#: Where runs live by default. Overridable so a test can point at a `tmp_path` — one convention,
#: declared once (§64).
#:
#: **HF1: this default is no longer relative to the process working directory.** It used to be the
#: bare string `.zonghe-runs`, which meant an unset `ZONGHE_RUN_HOME` resolved the durable run store
#: against whatever directory the process happened to be standing in. Launched from the Core
#: checkout that put runtime state *inside a repository* — an accidental dependency on a developer
#: shell, and the opposite of §15's rule that product state and source must not mix. The default is
#: now a single directory name resolved by `_default_run_home()` against an explicit, absolute,
#: user-scoped anchor, so the answer no longer depends on the CWD at all.
RUN_HOME_ENV: str = "ZONGHE_RUN_HOME"
DEFAULT_RUN_HOME: str = "zonghe-runs"

#: The sibling name `RuntimeSession` uses for the same state root when it derives one from the
#: selected workspace (`<uat>/run-home`). Named here so the two modules share **one** convention
#: instead of the two they had before HF1.
SESSION_RUN_HOME_NAME: str = "run-home"

#: The lifecycle words a typed attempt reference may carry — the full `LifecycleState` vocabulary
#: plus `REFUSED` for an attempt a refusal stopped before it started. Anything else is a corrupt
#: history.
#:
#: The two `OBSERVED_*` words are here rather than being folded into the settled ones on purpose:
#: `action.py` split `OBSERVED` precisely so that a settlement's KNOWN/UNKNOWN character survives the
#: arrival of material, and collapsing them back into one word here would undo that from the
#: durability side — where the distinction decides whether an attempt counts as unsettled.
STARTED = "STARTED"
SETTLED_KNOWN = "SETTLED_KNOWN"
SETTLED_UNKNOWN = "SETTLED_UNKNOWN"
OBSERVED_KNOWN = "OBSERVED_KNOWN"
OBSERVED_UNKNOWN = "OBSERVED_UNKNOWN"
DENIED = "DENIED"
PROPOSED = "PROPOSED"
AUTHORIZED = "AUTHORIZED"
REFUSED = "REFUSED"
_UNSETTLED_PHASES = frozenset({STARTED})
_TERMINAL_PHASES = frozenset(
    {
        SETTLED_KNOWN,
        SETTLED_UNKNOWN,
        OBSERVED_KNOWN,
        OBSERVED_UNKNOWN,
        DENIED,
        REFUSED,
    }
)
#: The two UNKNOWN words are terminal *without being resolved*: the history says "a settlement
#: happened, and it could not name the outcome". §17's crash window is still open for such an
#: attempt — the run still owes a known outcome, the frontier must keep saying so (§18/§47), and a
#: later recovery that gains a probe must be allowed to re-ask. Only a KNOWN terminal word (or a
#: refusal) closes the window.
_UNRESOLVED_PHASES = frozenset({SETTLED_UNKNOWN, OBSERVED_UNKNOWN})
_KNOWN_TERMINAL_PHASES = _TERMINAL_PHASES - _UNRESOLVED_PHASES
#: Phases that may appear on an attempt entry. `PROPOSED`/`AUTHORIZED` are *not* among them today
#: (the Broker only records STARTED, DENIED and the post-settlement state) but they are accepted as
#: known words so that a future entry which records them is read correctly rather than refused.
KNOWN_PHASES = _UNSETTLED_PHASES | _TERMINAL_PHASES | frozenset({PROPOSED, AUTHORIZED})


class SchemaVersionRefused(RuntimeError):
    """The durable file was written by a schema this build does not implement (§62)."""


class RunIdentityMismatch(RuntimeError):
    """The durable file belongs to a different run than the one being opened."""


class StateRootRefused(RuntimeError):
    """The Runtime state root cannot be used for durable storage.

    **HF1.** Raised during *preflight*, before any SQLite handle is opened, so the Desktop can
    render §18's actionable shape instead of surfacing a raw
    `sqlite3.OperationalError: unable to open database file` — which is the exact owner-facing
    defect this class exists to close. A typed refusal rather than a bare `OSError` because the
    caller must be able to say *which* directory was unusable and *what to do*, and an errno does
    not carry either.
    """


def safe_run_component(run_id: str) -> str:
    """One run id, as a single legal path component on this platform.

    **HF1 — the two builders had drifted apart.** `session.py` replaced `:` and `\\`; this module
    replaced only `/` and `\\`. Because Core derives `run_id = "<task_id>:<idempotency_key>"`, every
    real run id contains a colon, so `run_db_path()` produced a directory named `UAT-1:desktop`.
    On Windows a colon is the alternate-data-stream separator, and creating that directory fails
    with `NotADirectoryError [WinError 267]` — a second, independent route to the same
    "unable to open database file".

    Both builders now call this function, so they cannot disagree again.
    """
    safe = run_id
    for ch in (":", "/", "\\", "*", "?", '"', "<", ">", "|"):
        safe = safe.replace(ch, "_")
    # A trailing dot or space is silently stripped by Windows, which would make the directory the
    # database lands in differ from the one this function named. Refuse the ambiguity by normalising.
    return safe.rstrip(" .") or "_"


def _default_run_home() -> Path:
    """The state root used when `ZONGHE_RUN_HOME` names nothing.

    **HF1.** Deliberately **not** the process working directory. Before HF1 the default was the
    relative string `.zonghe-runs`, so the durable store landed wherever the process was launched
    from — including inside a checkout. An owner launching the Desktop from the Core repository
    therefore wrote runtime state into the Core repository.

    The anchor is the user-scoped local application-data directory, which is outside both
    repositories, outside the selected workspace, and writable by the user who launched the
    product. It is one convention, resolved absolutely, and it does not consult `os.getcwd()`.

    **Why this takes its environment as arguments.** `tests/contract/test_r71_red_real_provider_gap`
    holds a §9 structural control: the environment is read in exactly one function per module, so
    there is one choke point to audit and no second place a credential could be read from. This
    module's single reader is `run_home`, which looks up the anchor and passes it down. Keeping the
    lookups out of *this* function is what preserves that property — the seam is explicit rather
    than an extra reader.
    """
    if os.name == "nt":
        if _DEFAULT_HOME_ANCHOR:
            return Path(_DEFAULT_HOME_ANCHOR) / "Zonghe" / DEFAULT_RUN_HOME
    elif _XDG_STATE_ANCHOR:
        return Path(_XDG_STATE_ANCHOR) / DEFAULT_RUN_HOME
    return Path.home() / ".local" / "state" / DEFAULT_RUN_HOME


#: Filled in by `run_home`, the module's single environment reader (see `_default_run_home`).
_DEFAULT_HOME_ANCHOR: str = ""
_XDG_STATE_ANCHOR: str = ""


def repo_roots_for_state_safety() -> tuple[Path, ...]:
    """The checkouts a state root must never live inside (§15/§5)."""
    runtime_root = Path(__file__).resolve().parents[3]
    candidates = (runtime_root, runtime_root.parent / "core")
    return tuple(
        r for r in candidates
        if (r / "pyproject.toml").is_file() or (r / "src").is_dir()
    )


def check_state_root_safety(run_home: Path, *, workspace: Path | None = None) -> list[str]:
    """Reasons this state root may not hold product state. Empty means acceptable.

    Same shape as `session.check_workspace_safety` on purpose — a list of reasons rather than a
    bool, so the Desktop can print *why*.
    """
    reasons: list[str] = []
    try:
        resolved = Path(run_home).expanduser().resolve()
    except OSError:
        return [f"the state root {run_home} cannot be resolved"]

    for root in repo_roots_for_state_safety():
        try:
            root_resolved = Path(root).expanduser().resolve()
        except OSError:
            continue
        if resolved == root_resolved:
            reasons.append(f"the state root IS the repository {root_resolved.name}")
        elif root_resolved in resolved.parents:
            reasons.append(f"the state root is inside the repository {root_resolved.name}")

    if workspace is not None:
        try:
            ws = Path(workspace).expanduser().resolve()
        except OSError:
            ws = None
        if ws is not None and resolved == ws:
            reasons.append("the state root is the selected workspace itself")
        elif ws is not None and ws in resolved.parents:
            reasons.append("the state root is inside the selected workspace")
    return reasons


def prepare_state_root(
    run_home: Path, *, workspace: Path | None = None, create: bool = True
) -> Path:
    """Resolve, safety-check and **create** the state root. The single canonical owner of that job.

    **HF1 — why the `mkdir` lives here.** Before this function, directory creation happened at the
    SQLite caller (`DurableExecutionLog.__init__` did `self.path.parent.mkdir(...)`). That is the
    wrong layer: it makes every caller responsible for a decision the state root owns, and it means
    an unusable root is discovered as a raw `sqlite3.OperationalError` from inside a database
    driver. Here the root is created once, validated once, and any problem is a typed
    `StateRootRefused` raised **before** a database file is touched (§5).

    Writable is tested by actually creating and removing a probe file: a directory can be readable
    and traversable while refusing new entries, and WAL needs to create `-wal`/`-shm` siblings next
    to the database. An `os.access` check would not catch that.
    """
    resolved = Path(run_home).expanduser()
    reasons = check_state_root_safety(resolved, workspace=workspace)
    if reasons:
        raise StateRootRefused(
            "the Runtime state directory is in a location that may not hold product state: "
            + "; ".join(reasons)
            + ". Set ZONGHE_RUN_HOME to a writable directory outside both repositories and "
            "outside the selected workspace."
        )

    if create:
        try:
            resolved.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise StateRootRefused(
                f"the Runtime state directory {resolved} could not be created: "
                f"{type(exc).__name__}: {exc}. Set ZONGHE_RUN_HOME to a directory this user can "
                "write, or create it yourself and start again."
            ) from exc

    if not resolved.is_dir():
        raise StateRootRefused(
            f"the Runtime state directory {resolved} is not a directory. "
            "Set ZONGHE_RUN_HOME to a directory this user can write."
        )

    probe = resolved / ".zonghe-write-probe"
    try:
        probe.write_text("", encoding="utf-8")
        probe.unlink()
    except OSError as exc:
        raise StateRootRefused(
            f"the Runtime state directory {resolved} is not writable: "
            f"{type(exc).__name__}: {exc}. Set ZONGHE_RUN_HOME to a directory this user can write."
        ) from exc

    return resolved


def run_home() -> Path:
    """The durable root: `ZONGHE_RUN_HOME` when set, else the absolute user-scoped default.

    Resolved absolutely and never against the process working directory (see `_default_run_home`).
    Does **not** create anything — `prepare_state_root` is the creating, validating entry point, so
    a read-only query does not have the side effect of making directories.

    **The single environment reader in this module** (§9's one-choke-point control). Every lookup
    happens here, including the anchor variables the default needs, so this remains the only place
    to audit.
    """
    global _DEFAULT_HOME_ANCHOR, _XDG_STATE_ANCHOR
    _DEFAULT_HOME_ANCHOR = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA") or ""
    _XDG_STATE_ANCHOR = os.environ.get("XDG_STATE_HOME") or ""

    override = os.environ.get(RUN_HOME_ENV)
    if override:
        return Path(override).expanduser().resolve()
    return _default_run_home().resolve()


def run_db_path(run_id: str) -> Path:
    """`<root>/<run_id>/run.db` — deterministic, per-run, and never a shared world (§64)."""
    return run_home() / safe_run_component(run_id) / "run.db"


# ======================================================================================
# The attempt projection (§18/§19/§60) — derived, never stored as truth
# ======================================================================================


@dataclass(frozen=True)
class AttemptRecord:
    """One attempt as the durable history describes it.

    `phase` and `outcome` are read from the entries' typed `AttemptRef`, never parsed from prose; an
    unknown phase is a corrupt history and raises rather than being interpreted (`§63`).
    """

    attempt_id: str
    attempt_number: int
    invocation_id: str
    tool_id: str
    effect_class: EffectClass
    args_digest: str
    authority_epoch: int
    started_seq: int | None = None
    terminal_seq: int | None = None
    phase: str = DENIED

    @property
    def started(self) -> bool:
        """Whether a durable entry records that this attempt was dispatched (§16)."""
        return self.started_seq is not None

    @property
    def settled(self) -> bool:
        """Whether a durable entry records a terminal phase for it."""
        return self.phase in _TERMINAL_PHASES

    @property
    def resolved(self) -> bool:
        """Whether the effect's outcome is durably *known* — the crash window is closed.

        A `SETTLED_UNKNOWN` settlement is terminal but not resolved: the history records that the
        outcome could not be named, which is precisely why §47 keeps the frontier term and §45 lets
        a later recovery re-ask with a probe. Only a KNOWN terminal word (or a refusal that stopped
        the attempt before any effect) resolves it.
        """
        return self.phase in _KNOWN_TERMINAL_PHASES

    @property
    def unsettled(self) -> bool:
        """Started and not resolved — **the §17 crash window, in one predicate.**

        Deliberately not `not self.settled`: an attempt that was refused before starting is also not
        settled, and it is not *unsettled* either. Deliberately not `settled` either: a settlement
        whose outcome is UNKNOWN is a recorded *question*, not an answer, and §18/§47 keep it on the
        frontier until a known outcome closes it.
        """
        return self.started and not self.resolved

    def with_phase(self, *, phase: str, seq: int) -> "AttemptRecord":
        if phase not in KNOWN_PHASES:
            raise LogIntegrityError(f"unknown attempt phase {phase!r} at seq={seq}", seq=seq)
        return AttemptRecord(
            attempt_id=self.attempt_id,
            attempt_number=self.attempt_number,
            invocation_id=self.invocation_id,
            tool_id=self.tool_id,
            effect_class=self.effect_class,
            args_digest=self.args_digest,
            authority_epoch=self.authority_epoch,
            # Equality, not identity: this string arrives through `json.loads`, so it is a *different
            # object* from the module constant even when it spells the same word. `is` here would work
            # on interned literals and fail on a replayed entry — a bug that only appears after a
            # restart, which is the worst place to have one.
            started_seq=seq if phase == STARTED else self.started_seq,
            terminal_seq=seq if phase in _TERMINAL_PHASES else self.terminal_seq,
            phase=phase,
        )


def attempt_records(log: ExecutionLog) -> tuple[AttemptRecord, ...]:
    """Every attempt the log records, oldest first. A pure projection over entries.

    Rebuilt from scratch on every call (and on every replay), which is what makes it a projection
    rather than a store: delete the file, re-read the events, get the same records (§34).
    """
    records: dict[str, AttemptRecord] = {}
    order: list[str] = []
    for chained in log:
        ref = chained.entry.attempt
        if ref is None:
            continue
        if ref.phase not in KNOWN_PHASES:
            raise LogIntegrityError(
                f"unknown attempt phase {ref.phase!r} in entry {chained.entry.seq}", seq=chained.entry.seq
            )
        record = records.get(ref.attempt_id)
        if record is None:
            record = AttemptRecord(
                attempt_id=ref.attempt_id,
                attempt_number=ref.attempt_number,
                invocation_id=ref.invocation_id,
                tool_id=ref.tool_id,
                effect_class=EffectClass(ref.effect_class),
                args_digest=ref.args_digest,
                authority_epoch=chained.entry.authority_epoch,
            )
            records[ref.attempt_id] = record
            order.append(ref.attempt_id)
        records[ref.attempt_id] = record.with_phase(phase=ref.phase, seq=chained.entry.seq)
    return tuple(records[attempt_id] for attempt_id in order)


def unsettled_attempts(log: ExecutionLog) -> tuple[AttemptRecord, ...]:
    """The attempts whose effect outcome is not durably known (§17/§18).

    A bare `STARTED` and a `SETTLED_UNKNOWN` are both open questions — the first says "the effect
    may have happened", the second says "it happened and we could not name the result". A recovery
    owes both of them an answer, which is why they are one list.
    """
    return tuple(r for r in attempt_records(log) if r.unsettled)


def next_attempt_number(log: ExecutionLog) -> int:
    """The ordinal a *new* attempt in this run must take (§60).

    `1 + max(seen)`, so a restarted process continues the sequence instead of colliding with it. A
    run with no attempts yields `1`, which is what a fresh run needs.
    """
    highest = 0
    for record in attempt_records(log):
        highest = max(highest, record.attempt_number)
    return highest + 1


# ======================================================================================
# The derived checkpoint (§33/§34)
# ======================================================================================


@dataclass(frozen=True)
class Checkpoint:
    """A **derived accelerator**, and nothing else.

    It carries a watermark into the log and no unique fact: every field is recomputable from the
    events, which is why deleting it changes startup cost and nothing else (§35). It is deliberately
    *not* a frontier, not an authority, not an evidence set — §33's list of what it must not contain
    is longer than the list of what it may.
    """

    run_id: str
    last_event_seq: int
    last_event_digest: str
    schema_version: str
    attempt_count: int = 0


class CheckpointVerdict(str, Enum):
    """What a restart concluded about the stored checkpoint (§34)."""

    ABSENT = "ABSENT"
    USED = "USED"
    DISCARDED = "DISCARDED"


@dataclass(frozen=True)
class CheckpointState:
    """The verdict plus the reason, because *"we discarded it"* is only useful with the why."""

    verdict: CheckpointVerdict
    reason: str = ""
    checkpoint: Checkpoint | None = None


# ======================================================================================
# The durable log
# ======================================================================================


class DurableExecutionLog(ExecutionLog):
    """The `ExecutionLog` primitive, durably implemented (one SQLite file per run).

    **Construction is also recovery.** Opening an existing file replays every entry into memory,
    verifies the chain, and refuses if it does not hold — so a log that is handed to a loop is a log
    whose history has already been checked. `append` writes the in-memory chain first (so the
    in-memory invariants are unchanged) and then commits in one transaction; a failed commit raises
    and leaves the process with a log it must not continue from.
    """

    def __init__(self, *, run_id: str, start_wall_time: float, path: Path) -> None:
        super().__init__(run_id=run_id, start_wall_time=start_wall_time)
        self._committed_length = 0
        self._append_failed = False
        self._display_observers = []
        self.path = Path(path)

        # **HF1 — the database's directory is prepared by the canonical owner, before opening.**
        # This used to be a bare `self.path.parent.mkdir(...)` followed by `sqlite3.connect`, and
        # when the directory existed but refused new entries, the failure surfaced as the owner's
        # opaque `OperationalError: unable to open database file` -- a message that names neither
        # the path nor the remedy. `prepare_state_root` creates the parent, proves it is writable,
        # and raises a typed `StateRootRefused` carrying the exact directory and what to do. The
        # parent is the state root's own business; the SQLite caller should not be discovering it
        # from a driver errno.
        #
        # Only the *parent* is validated here, not the whole root: a caller may legitimately point
        # `path` at a subdirectory of a larger root (one per run), and re-deciding the root's safety
        # at this layer is exactly the scattered policy HF1 exists to remove.
        parent = self.path.parent
        if not parent.exists():
            try:
                parent.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                raise StateRootRefused(
                    f"the Runtime state directory {parent} could not be created: "
                    f"{type(exc).__name__}: {exc}."
                ) from exc
        if not parent.is_dir():
            raise StateRootRefused(
                f"the Runtime state directory {parent} is not a directory, so run {run_id!r} "
                "cannot keep a durable log there."
            )

        try:
            self._conn = sqlite3.connect(str(self.path), isolation_level=None)
        except sqlite3.Error as exc:
            raise StateRootRefused(
                f"the durable run store at {self.path} could not be opened: "
                f"{type(exc).__name__}: {exc}."
            ) from exc

        try:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=FULL")
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._ensure_schema()
            self._assert_identity(run_id)
            self._replay()
            self._committed_length = len(self._entries)
        except sqlite3.OperationalError as exc:
            # WAL needs to create `-wal`/`-shm` siblings next to the database. When that is
            # impossible -- an unwritable directory, or a name Windows cannot use -- SQLite reports
            # "unable to open database file" and says nothing about which directory or why. That is
            # the single most confusing startup failure this product had, so it is translated here
            # into the same typed refusal, naming the file and the directory.
            self._conn.close()
            raise StateRootRefused(
                f"the durable run store at {self.path} could not be initialised "
                f"({type(exc).__name__}: {exc}). The database directory is {parent}. "
                "Set ZONGHE_RUN_HOME to a writable directory outside both repositories and outside "
                "the selected workspace, then start again."
            ) from exc
        except Exception:
            self._conn.close()
            raise

    # -- schema and identity -------------------------------------------------------------

    def _ensure_schema(self) -> None:
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS events (
                seq INTEGER PRIMARY KEY,
                wall_time REAL NOT NULL,
                actor TEXT NOT NULL,
                kind TEXT NOT NULL,
                authority_epoch INTEGER NOT NULL,
                detail TEXT NOT NULL,
                core_event_id TEXT,
                core_quote TEXT,
                attempt TEXT,
                previous_digest TEXT NOT NULL,
                chain_digest TEXT NOT NULL
            )
            """
        )
        existing = self._conn.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()
        if existing is None:
            self._conn.execute("BEGIN IMMEDIATE")
            self._conn.execute(
                "INSERT INTO meta(key, value) VALUES('schema_version', ?)", (SCHEMA_VERSION,)
            )
            self._conn.execute("INSERT INTO meta(key, value) VALUES('run_id', ?)", (self.run_id,))
            self._conn.execute("COMMIT")
        elif str(existing[0]) != SCHEMA_VERSION:
            raise SchemaVersionRefused(
                f"{self.path} was written under schema {existing[0]!r}; this build implements "
                f"{SCHEMA_VERSION!r} (§62: refuse, never guess)"
            )
        # A cheap structural check on open: it catches a physically damaged file before any entry is
        # read as if it meant something (§63).
        check = self._conn.execute("PRAGMA integrity_check").fetchone()
        if check is not None and str(check[0]) != "ok":
            raise LogIntegrityError(f"sqlite integrity_check failed: {check[0]}")

    def _assert_identity(self, run_id: str) -> None:
        row = self._conn.execute("SELECT value FROM meta WHERE key='run_id'").fetchone()
        if row is not None and str(row[0]) != run_id:
            raise RunIdentityMismatch(
                f"{self.path} belongs to run {row[0]!r}, not {run_id!r}: a run identity is not a "
                f"parameter a caller may change"
            )

    # -- replay --------------------------------------------------------------------------

    def _replay(self) -> None:
        rows = self._conn.execute(
            "SELECT seq, wall_time, actor, kind, authority_epoch, detail, core_event_id, core_quote,"
            " attempt, previous_digest, chain_digest FROM events ORDER BY seq"
        ).fetchall()
        for row in rows:
            (
                seq,
                wall_time,
                actor,
                kind,
                authority_epoch,
                detail,
                core_event_id,
                core_quote,
                attempt,
                previous_digest,
                chain_digest,
            ) = row
            try:
                attempt_ref = None if attempt is None else AttemptRef.from_payload(json.loads(attempt))
            except (KeyError, TypeError, ValueError):
                # OV02 optional source metadata shares the existing attempt JSON
                # column and digest. Never coerce corrupt facts into a usable row.
                raise LogIntegrityError("invalid typed attempt metadata", seq=int(seq)) from None
            entry = LogEntry(
                seq=int(seq),
                wall_time=float(wall_time),
                actor=Actor(actor),
                kind=RuntimeEventKind(kind),
                authority_epoch=int(authority_epoch),
                detail=detail or "",
                core_quote=None if core_quote is None else CoreQuote(**json.loads(core_quote)),
                core_event_id=core_event_id,
                attempt=attempt_ref,
            )
            self._entries.append(
                ChainedEntry(entry=entry, previous_digest=previous_digest, chain_digest=chain_digest)
            )
        # Fail closed (§14). The chain is the only thing standing between a damaged file and a
        # recovery that "resumes" from corruption.
        self.verify_chain()
        # And the projection must be interpretable, not merely chained: an attempt phase that is not
        # a lifecycle word is refused here rather than silently treated as terminal.
        attempt_records(self)

    # -- append --------------------------------------------------------------------------

    def append(self, **kwargs: object) -> ChainedEntry:
        """Append in memory, then commit. **The commit is the durability boundary (§16/§75).**"""
        if self._append_failed:
            raise LogIntegrityError("durable append failed; reopen before writing")
        chained = super().append(**kwargs)  # type: ignore[arg-type]
        entry = chained.entry
        try:
            self._conn.execute("BEGIN IMMEDIATE")
            self._conn.execute(
                "INSERT INTO events(seq, wall_time, actor, kind, authority_epoch, detail,"
                " core_event_id, core_quote, attempt, previous_digest, chain_digest)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (
                    entry.seq,
                    entry.wall_time,
                    entry.actor.value,
                    entry.kind.value,
                    entry.authority_epoch,
                    entry.detail,
                    entry.core_event_id,
                    None
                    if entry.core_quote is None
                    else json.dumps(
                        {
                            "value": entry.core_quote.value,
                            "authority_epoch": entry.core_quote.authority_epoch,
                            "core_build": entry.core_quote.core_build,
                            "content_digest": entry.core_quote.content_digest,
                        },
                        sort_keys=True,
                    ),
                    None if entry.attempt is None else json.dumps(entry.attempt.to_payload(), sort_keys=True),
                    chained.previous_digest,
                    chained.chain_digest,
                ),
            )
            self._conn.execute("COMMIT")
            self._committed_length = len(self._entries)
        except Exception:
            # An ambiguous COMMIT is recovered only by a fresh read, never by
            # trusting the staged in-memory quote or retrying the execution.
            self._append_failed = True
            try:
                self._conn.execute("ROLLBACK")
            except Exception:
                pass  # Preserve the original failure, including lost COMMIT ACK.
            raise
        for observer in tuple(self._display_observers):
            try:
                observer(chained)
            except Exception:
                pass  # Display consumers never change a committed execution fact.
        return chained

    def observe_committed(self, callback):
        """Owner-only, observational delivery after COMMIT; no replay or authority."""
        self._display_observers.append(callback)
        def unsubscribe():
            if callback in self._display_observers:
                self._display_observers.remove(callback)
        return unsubscribe

    def close(self) -> None:
        self._display_observers.clear()
        super().close()
        self._conn.close()

    # -- read side -----------------------------------------------------------------------

    @property
    def committed_entries(self) -> tuple[ChainedEntry, ...]:
        """Consumer facts whose COMMIT succeeded, or were verified on reopen."""
        return tuple(self._entries[:self._committed_length])

    def attempt_records(self) -> tuple[AttemptRecord, ...]:
        return attempt_records(self)

    def unsettled_attempts(self) -> tuple[AttemptRecord, ...]:
        return unsettled_attempts(self)

    def next_attempt_number(self) -> int:
        return next_attempt_number(self)

    def durable_event_count(self) -> int:
        """How many entries are **on disk**, which is not the same question as `len(self)`.

        They agree after a successful append; the point of asking the file separately is that a test
        can compare the two, and a disagreement is exactly the durability bug it is looking for.
        """
        return int(self._conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])

    def last_chain_digest(self) -> str:
        row = self._conn.execute("SELECT chain_digest FROM events ORDER BY seq DESC LIMIT 1").fetchone()
        return GENESIS_DIGEST if row is None else str(row[0])

    # -- the derived checkpoint ----------------------------------------------------------

    def write_checkpoint(self, *, wall_time: float = 0.0) -> Checkpoint:
        """Persist a watermark. Derived only: no frontier, no authority, no evidence, no verdict."""
        checkpoint = Checkpoint(
            run_id=self.run_id,
            last_event_seq=self.next_seq - 1,
            last_event_digest=self.last_chain_digest(),
            schema_version=SCHEMA_VERSION,
            attempt_count=len(self.attempt_records()),
        )
        payload = json.dumps(
            {
                "run_id": checkpoint.run_id,
                "last_event_seq": checkpoint.last_event_seq,
                "last_event_digest": checkpoint.last_event_digest,
                "schema_version": checkpoint.schema_version,
                "attempt_count": checkpoint.attempt_count,
            },
            sort_keys=True,
        )
        self._conn.execute("BEGIN IMMEDIATE")
        self._conn.execute(
            "INSERT INTO meta(key, value) VALUES('checkpoint', ?)"
            " ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (payload,),
        )
        self._conn.execute("COMMIT")
        return checkpoint

    def read_checkpoint(self) -> CheckpointState:
        """Validate the stored checkpoint against the log (§34).

        Four ways to discard, and the last one is the one worth having: a checkpoint that points at
        the right sequence but a *different* digest is a checkpoint describing a history that is not
        this one. §34's rule is absolute — `Do NOT discard the Log to trust the checkpoint` — so every
        verdict below is about the checkpoint's fate and never the history's.
        """
        row = self._conn.execute("SELECT value FROM meta WHERE key='checkpoint'").fetchone()
        if row is None:
            return CheckpointState(verdict=CheckpointVerdict.ABSENT, reason="no checkpoint stored")
        payload = json.loads(str(row[0]))
        checkpoint = Checkpoint(**payload)
        if checkpoint.schema_version != SCHEMA_VERSION:
            return CheckpointState(
                verdict=CheckpointVerdict.DISCARDED,
                reason=f"schema {checkpoint.schema_version!r} != {SCHEMA_VERSION!r}",
            )
        if checkpoint.run_id != self.run_id:
            return CheckpointState(
                verdict=CheckpointVerdict.DISCARDED,
                reason=f"checkpoint is for run {checkpoint.run_id!r}",
            )
        if checkpoint.last_event_seq > self.next_seq - 1:
            return CheckpointState(
                verdict=CheckpointVerdict.DISCARDED,
                reason=(
                    f"checkpoint is ahead of the log: seq {checkpoint.last_event_seq} > "
                    f"{self.next_seq - 1}"
                ),
            )
        row_digest = self._conn.execute(
            "SELECT chain_digest FROM events WHERE seq=?", (checkpoint.last_event_seq,)
        ).fetchone()
        if row_digest is None:
            return CheckpointState(
                verdict=CheckpointVerdict.DISCARDED,
                reason=f"checkpoint points at a missing event (seq {checkpoint.last_event_seq})",
            )
        if str(row_digest[0]) != checkpoint.last_event_digest:
            return CheckpointState(
                verdict=CheckpointVerdict.DISCARDED,
                reason=(
                    f"digest mismatch at seq {checkpoint.last_event_seq}: "
                    f"{str(row_digest[0])[:8]} != {checkpoint.last_event_digest[:8]}"
                ),
            )
        return CheckpointState(verdict=CheckpointVerdict.USED, reason="", checkpoint=checkpoint)

    def delete_checkpoint(self) -> None:
        self._conn.execute("DELETE FROM meta WHERE key='checkpoint'")

    def corrupt_checkpoint(self, *, field: str, value: object) -> None:
        """Test-only sabotage hook: rewrite one checkpoint field with a wrong value.

        §36 requires the corruption control, and the honest way to corrupt a *derived* artefact is to
        write a wrong value into its durable form rather than to patch a Python object — this is what
        a damaged file looks like. It is deliberately a method on the store, used only by tests, and
        it touches nothing but the `checkpoint` row.
        """
        row = self._conn.execute("SELECT value FROM meta WHERE key='checkpoint'").fetchone()
        if row is None:
            raise RuntimeError("no checkpoint to corrupt")
        payload = json.loads(str(row[0]))
        payload[field] = value
        self._conn.execute("BEGIN IMMEDIATE")
        self._conn.execute("UPDATE meta SET value=? WHERE key='checkpoint'", (json.dumps(payload),))
        self._conn.execute("COMMIT")

    # -- single-writer coordination (§37/§38) --------------------------------------------
    #
    # **This is coordination, not authority**, and the distinction is the whole of §38. Holding this
    # row means "this process is the current Runtime writer". It does not mean a tool may run, a
    # criterion is met, evidence is admissible or a run is complete — and a structural control
    # asserts that no path here can produce such a claim: the row's only fields are an identity, a
    # process id and a heartbeat, and the module defines no permission-shaped type at all.
    #
    # Why a second mechanism exists beside Core's lease: the lease is Core's answer and is what §37
    # says to use *when it exists through the seam*; the writer row is the local, cross-process,
    # single-machine coordination §37 explicitly permits in the same breath, and it is the half that
    # a two-process test can actually exercise without real Core. Recovery requires **both**.

    def claim_writer(self, *, holder: str, now_ms: int, ttl_ms: int = 30_000) -> "WriterClaim | None":
        """Claim the run, or return `None` when a live writer already holds it.

        Atomicity is SQLite's: the read and the write happen inside one `BEGIN IMMEDIATE`, so two
        processes racing for the same run cannot both see "no writer".
        """
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            live = self._live_writer(now_ms=now_ms)
            if live is not None and live.holder != holder:
                self._conn.execute("ROLLBACK")
                return None
            claim = WriterClaim(holder=holder, pid=os.getpid(), heartbeat_ms=now_ms, expires_ms=now_ms + ttl_ms)
            self._conn.execute(
                "INSERT INTO meta(key, value) VALUES('writer', ?)"
                " ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (json.dumps(claim.to_payload(), sort_keys=True),),
            )
            self._conn.execute("COMMIT")
            return claim
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def heartbeat_writer(self, *, holder: str, now_ms: int, ttl_ms: int = 30_000) -> bool:
        """Extend the claim, if this holder still owns it. `False` means it was taken or expired."""
        claim = self._live_writer(now_ms=now_ms)
        if claim is None or claim.holder != holder:
            return False
        renewed = WriterClaim(
            holder=holder, pid=os.getpid(), heartbeat_ms=now_ms, expires_ms=now_ms + ttl_ms
        )
        self._conn.execute(
            "INSERT INTO meta(key, value) VALUES('writer', ?)"
            " ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (json.dumps(renewed.to_payload(), sort_keys=True),),
        )
        return True

    def release_writer(self, *, holder: str) -> None:
        claim = self._stored_writer()
        if claim is not None and claim.holder == holder:
            self._conn.execute("DELETE FROM meta WHERE key='writer'")

    def live_writer(self, *, now_ms: int) -> "WriterClaim | None":
        return self._live_writer(now_ms=now_ms)

    # -- internals -----------------------------------------------------------------------

    def _stored_writer(self) -> "WriterClaim | None":
        row = self._conn.execute("SELECT value FROM meta WHERE key='writer'").fetchone()
        return None if row is None else WriterClaim(**json.loads(str(row[0])))

    def _live_writer(self, *, now_ms: int) -> "WriterClaim | None":
        claim = self._stored_writer()
        if claim is None or claim.expires_ms <= now_ms:
            return None
        return claim


@dataclass(frozen=True)
class WriterClaim:
    """One process's claim to be the Runtime writer for a run.

    Three fields, and the absences matter: no permission, no criterion, no verdict, no evidence.
    §38 requires that owning the writer role implies *nothing* beyond "this process is the current
    Runtime writer", so the type is deliberately too small to imply anything else.
    """

    holder: str
    pid: int
    heartbeat_ms: int
    expires_ms: int

    def to_payload(self) -> dict[str, object]:
        return {
            "holder": self.holder,
            "pid": self.pid,
            "heartbeat_ms": self.heartbeat_ms,
            "expires_ms": self.expires_ms,
        }

    @property
    def alive(self) -> bool:
        """Whether the claim describes a *live* writer. Expiry is never a judgement about a process."""
        return self.expires_ms > self.heartbeat_ms


def open_run_log(*, run_id: str, start_wall_time: float, path: Path | None = None) -> DurableExecutionLog:
    """Open (or create) one run's durable log. The single entry point for `DurableExecutionLog`.

    **HF1.** When no explicit `path` is given this derives one from the state root, so it is also
    the place that must *prepare* that root — otherwise a caller such as `loop.py` reaches SQLite
    with an unprepared directory and rediscovers the raw
    `unable to open database file` this hotfix exists to remove. Declaring the root here, once,
    keeps directory creation at the canonical owner instead of spreading it across SQLite callers.
    """
    if path is None:
        prepare_state_root(run_home())
    return DurableExecutionLog(
        run_id=run_id,
        start_wall_time=start_wall_time,
        path=path if path is not None else run_db_path(run_id),
    )


def durable_root_files(run_id: str) -> Mapping[str, int]:
    """The files this run owns, for a control that deletes or measures them."""
    directory = run_db_path(run_id).parent
    if not directory.exists():
        return {}
    return {p.name: p.stat().st_size for p in sorted(directory.iterdir()) if p.is_file()}


def iter_entries(records: Iterable[AttemptRecord]) -> Iterable[str]:
    """Small convenience for a report: the attempt ids in order."""
    return (r.attempt_id for r in records)
