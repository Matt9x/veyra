from __future__ import annotations

import json
import sqlite3
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .contracts import ExecutionPlan, Observation, ProviderResponse, VerificationReport
from .events import EventEnvelope
from .state import RunState

# Bumped whenever a migration is added below. A database that records a *higher*
# version than this code knows was written by a newer Veritas: refusing it is the only
# honest answer, because the alternative is reading columns whose meaning has changed.
SCHEMA_VERSION = 5


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class SchemaTooNewError(RuntimeError):
    """The database was written by a newer schema than this code implements.

    This is the negative control WP-03b's brief names: un-migrated code must refuse a
    migrated database explicitly, rather than silently misreading it.
    """


class SchemaMigrationError(RuntimeError):
    """A migration could not be applied."""


@dataclass(frozen=True)
class FollowPage:
    """One pull of a run's event stream, plus what a caller needs to resume (G1).

    ``cursor`` is the sequence a caller passes back as ``after_sequence``. ``watermark``
    is the highest sequence this run had **at the same read**, which is the only thing
    that licenses the claim "caught up": ``cursor == watermark``. It is deliberately not
    derived from the page, because the page is capped by ``limit`` and a full page would
    then always pretend to have reached the end.

    ``has_more`` means "at least one more row exists past this page", decided by asking
    for one row beyond ``limit`` rather than by a second COUNT: the log is being written
    while we read, and two statements are two different moments.
    """

    events: list[dict]
    cursor: int
    has_more: bool
    watermark: int


def _columns(connection: sqlite3.Connection, table: str) -> set[str]:
    rows = connection.execute(f"PRAGMA table_info({table})").fetchall()
    return {row["name"] for row in rows}


def _migrate_to_v1(connection: sqlite3.Connection) -> None:
    """The original two tables. Repeated verbatim so a fresh database is the v1 shape."""
    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS runs (
            run_id TEXT PRIMARY KEY,
            task_id TEXT NOT NULL,
            state_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS events (
            sequence INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id TEXT NOT NULL REFERENCES runs(run_id),
            event_id TEXT NOT NULL UNIQUE,
            event_type TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        """
    )


def _migrate_to_v2(connection: sqlite3.Connection) -> None:
    """Typed events, the tool-invocation record, and run segments.

    Additive in both directions that matter: the nine legacy ``event_type`` values keep
    working (the new columns are nullable), and a v1 database gains the new tables
    without its existing rows being touched.
    """
    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS tool_invocations (
            invocation_id TEXT PRIMARY KEY,
            run_id TEXT NOT NULL,
            correlation_id TEXT NOT NULL,
            tool TEXT NOT NULL,
            effect_class TEXT NOT NULL,
            args_digest TEXT NOT NULL DEFAULT '',
            state TEXT NOT NULL,
            authorization_decision TEXT,
            outcome TEXT,
            outcome_reason TEXT,
            intent_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS tool_invocations_run ON tool_invocations(run_id, intent_at);
        CREATE TABLE IF NOT EXISTS run_segments (
            run_id TEXT NOT NULL,
            generation INTEGER NOT NULL,
            lease_id TEXT,
            lease_owner TEXT,
            lease_heartbeat_at REAL,
            opened_at TEXT NOT NULL,
            closed_at TEXT,
            close_reason TEXT,
            PRIMARY KEY (run_id, generation)
        );
        """
    )
    for column, declaration in (("correlation_id", "TEXT"), ("kind", "TEXT"), ("schema_version", "TEXT")):
        if column not in _columns(connection, "events"):
            connection.execute(f"ALTER TABLE events ADD COLUMN {column} {declaration}")


def _migrate_to_v3(connection: sqlite3.Connection) -> None:
    """**RH0-B:** persist the run's canonical spec digest on the ``runs`` row.

    Why this column exists. `open_run` is idempotent on ``(task_id, idempotency_key)``
    and a re-open attaches to the existing run. Before RH0 the attach compared nothing:
    the peer read the spec from ``spec_ref`` and used *that* as the run's spec, so a
    caller that reused a key with a DIFFERENT spec body was attached silently and told
    only ``admitted=false``. Nothing unsafe followed — authority, verdicts and DONE all
    derive from the spec Core holds — but the caller received no contradiction, and an
    operator could reasonably believe their new spec had taken effect.

    The fix persists what Core **already computes**: ``runner._spec_digest`` is a pure,
    domain-separated function of the canonical `TaskSpec` that Core uses for the
    authority binding today. No new signed field, no ABI change, no new hash invented in
    the Runtime — the comparison uses Core's own existing identity.

    Additive and one-way, like every migration here: a v1/v2 database opens and migrates
    forward in place, and pre-existing rows get an empty digest, which the peer treats as
    "not recorded" rather than as a mismatch, so no historical run is invalidated.
    """
    if "spec_digest" not in _columns(connection, "runs"):
        connection.execute("ALTER TABLE runs ADD COLUMN spec_digest TEXT NOT NULL DEFAULT ''")

def _migrate_to_v4(connection: sqlite3.Connection) -> None:
    """**G7 (ADR-0057): the store describes itself on disk.

    A ``store_meta`` table records, in the database itself, the facts a
    future reader needs before trusting any other byte: the schema version
    the writer implemented, every migration description, and when the file
    was created and last opened writable. A database whose ``events`` table
    some future format reshapes is still classifiable from this one table --
    the DSH session-format contract's ``readHeader`` distinction (current /
    migration-required / unsupported / malformed) is what this enables.
    Additive and one-way, like every migration here."""
    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS store_meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            recorded_at TEXT NOT NULL
        );
        """
    )


def _migrate_to_v5(connection: sqlite3.Connection) -> None:
    """**PW-5.1 (SESSION_TREE): session lineage -- who forked from whom, at which event.**

    ONE additive table. A fork is a CANDIDATE run: the lineage row records the
    parent and the anchor event, and nothing in this table can finish a run --
    the verifier remains the only DONE authority. Additive and one-way like
    every migration here: a v4 database opens and gains the table in place,
    existing rows are untouched, and a read-only open writes nothing.
    """
    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS run_lineage (
            run_id TEXT PRIMARY KEY,
            parent_run_id TEXT NOT NULL,
            fork_event_id TEXT NOT NULL,
            fork_kind TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS run_lineage_parent ON run_lineage(parent_run_id);
        """
    )


MIGRATIONS = (
    (1, "runs and events", _migrate_to_v1),
    (2, "tool_invocations, run_segments, typed event columns", _migrate_to_v2),
    (3, "runs.spec_digest — the canonical TaskSpec identity a re-open is checked against", _migrate_to_v3),
    (4, "store_meta — the store describes itself: schema identity on disk (G7/ADR-0057)", _migrate_to_v4),
    (5, "run_lineage — session tree: fork parent/anchor event (PW-5.1)", _migrate_to_v5),
)


class StateStore:
    """Single-writer SQLite state and append-only event store.

    Schema history (one-way; there is no downgrade path by design):

        v1  runs, events                                  -- the original two tables
        v2  + tool_invocations, run_segments, schema_migrations
            + events.correlation_id / kind, keeping the nine legacy event types
        v3  + runs.spec_digest (RH0-B)
        v4  + store_meta (G7/ADR-0057): schema identity recorded in the file itself

    A v1 database opens and migrates forward in place. A **read-only** open never
    migrates: an old task directory can be inspected without being rewritten, which is
    what makes "the history is still readable" true rather than aspirational.
    """

    def __init__(self, path: Path, *, read_only: bool = False):
        self.path = Path(path)
        self.read_only = bool(read_only)
        if not self.read_only:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        target = f"file:{self.path.as_posix()}?mode=ro" if self.read_only else str(self.path)
        self.connection = sqlite3.connect(target, uri=self.read_only)
        self.connection.row_factory = sqlite3.Row
        if not self.read_only:
            self.connection.execute("PRAGMA foreign_keys = ON")
        self._migrate()

    # -- schema migration ------------------------------------------------------

    def _existing_tables(self) -> set[str]:
        rows = self.connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
        return {row["name"] for row in rows}

    def schema_version(self) -> int:
        """The highest applied migration, or 0 for a pre-migration database."""
        if "schema_migrations" not in self._existing_tables():
            return 0
        row = self.connection.execute("SELECT COALESCE(MAX(version), 0) AS v FROM schema_migrations").fetchone()
        return int(row["v"])

    def _migrate(self) -> None:
        current = self.schema_version()
        if current > SCHEMA_VERSION:
            raise SchemaTooNewError(
                f"{self.path} records schema version {current} but this code implements {SCHEMA_VERSION}; "
                "refusing to read a database whose columns may mean something else"
            )
        if current == SCHEMA_VERSION:
            if not self.read_only:
                self.connection.commit()
            return
        if self.read_only:
            # Read-only opens never write. The older tables are still readable; the new
            # ones are simply absent, which the query methods report as empty.
            return
        self.connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                description TEXT NOT NULL,
                applied_at TEXT NOT NULL
            );
            """
        )
        for version, description, apply_migration in MIGRATIONS:
            if version <= current:
                continue
            try:
                with self.connection:
                    apply_migration(self.connection)
            except sqlite3.Error as error:
                raise SchemaMigrationError(f"migration {version} ({description}) failed: {error}") from error
            current = version
        with self.connection:
            for version, description, _ in MIGRATIONS:
                self.connection.execute(
                    "INSERT OR REPLACE INTO schema_migrations(version, description, applied_at) VALUES (?, ?, ?)",
                    (version, description, _now()),
                )
        self.connection.commit()
        self._record_store_meta(fresh={current == 0})

    def _record_store_meta(self, *, fresh: bool) -> None:
        """Write the on-disk self-description (**G7**, ADR-0057).

        Called on every writable open after migrations. ``created_at`` is
        written exactly once (an INSERT that only fires when absent); the
        schema identity rows are refreshed so the file always describes the
        code that last wrote it. Read-only opens never reach here.
        """
        now = _now()
        with self.connection:
            self.connection.execute(
                "INSERT OR IGNORE INTO store_meta(key, value, recorded_at) VALUES ('created_at', ?, ?)",
                (now, now),
            )
            rows = [
                ("schema_version", str(SCHEMA_VERSION)),
                ("writer", "veritas.store"),
                ("migrations", json.dumps([
                    {"version": version, "description": description}
                    for version, description, _ in MIGRATIONS
                ], sort_keys=True)),
                ("last_opened_writable_at", now),
            ]
            for key, value in rows:
                self.connection.execute(
                    "INSERT OR REPLACE INTO store_meta(key, value, recorded_at) VALUES (?, ?, ?)",
                    (key, value, now),
                )

    def describe(self) -> dict:
        """Read the on-disk self-description without migrating (**G7**).

        Safe on any open mode and any schema this file may hold: the answer
        names what the file says about itself, and nothing is rewritten. A
        pre-v4 database (or a legacy file with no meta table) reports the
        schema facts that ARE readable instead of failing -- the same
        "absent is a fact, not an error" discipline as every reader here.
        """
        meta: dict[str, object] = {}
        if "store_meta" in self._existing_tables():
            for row in self.connection.execute("SELECT key, value, recorded_at FROM store_meta").fetchall():
                meta[row["key"]] = row["value"]
        return {
            "schema_version": self.schema_version(),
            "implemented_schema_version": SCHEMA_VERSION,
            # A read-only open never migrates, so "migration required" is the honest
            # name for "this file is behind and this open cannot fix it"; a writable
            # open has already migrated before describe() is reachable.
            "migration_required": self.read_only and self.schema_version() < SCHEMA_VERSION,
            "meta": meta,
            "migrations_recorded": [
                {"version": version, "description": description} for version, description, _ in MIGRATIONS
            ],
        }
    def close(self) -> None:
        self.connection.close()

    def create_run(self, state: RunState, *, manifest: dict[str, Any] | None = None,
                   spec_digest: str = "") -> None:
        """Create the run row.

        ``spec_digest`` (**RH0-B**) is the canonical identity of the TaskSpec this run was
        opened under, so a later re-open of the same idempotency key can be checked
        against it instead of attaching silently. It is Core's own ``_spec_digest``; the
        caller supplies it because the store deliberately does not import the runner.
        """
        payload = state.model_dump(mode="json")
        with self.connection:
            self.connection.execute(
                "INSERT INTO runs(run_id, task_id, state_json, created_at, spec_digest)"
                " VALUES (?, ?, ?, ?, ?)",
                (state.run_id, state.task_id, json.dumps(payload, sort_keys=True), _now(),
                 spec_digest),
            )
            self._append_event(state.run_id, "RUN_CREATED", {
                "state": payload, "manifest": manifest or {}, "spec_digest": spec_digest,
            })

    def recorded_spec_digest(self, run_id: str) -> str:
        """The canonical TaskSpec digest recorded when this run was created (**RH0-B**).

        Empty string means the run predates the column (a migrated v1/v2 database), which
        callers must read as *not recorded* rather than as a mismatch: refusing a
        historical run because it lacks a field that did not exist would invalidate
        evidence rather than protect it.
        """
        row = self.connection.execute(
            "SELECT spec_digest FROM runs WHERE run_id = ?", (run_id,)
        ).fetchone()
        if row is None:
            raise KeyError(run_id)
        return str(row["spec_digest"] or "")

    def save_state(self, state: RunState) -> None:
        payload = state.model_dump(mode="json")
        with self.connection:
            self.connection.execute(
                "UPDATE runs SET state_json = ? WHERE run_id = ?",
                (json.dumps(payload, sort_keys=True), state.run_id),
            )
            self._append_event(state.run_id, "STATE", payload)

    def load_state(self, run_id: str) -> RunState:
        row = self.connection.execute("SELECT state_json FROM runs WHERE run_id = ?", (run_id,)).fetchone()
        if row is None:
            raise KeyError(run_id)
        return RunState.model_validate_json(row["state_json"])

    # -- the obligation demand ledger (ADR-0040 P4-E) ----------------------------

    def obligation_activations(self, task_id: str, authority_digest: str) -> list[dict]:
        """The demands this task already opened under ``authority_digest``, oldest first.

        Read-only, and deliberately not a typed event: an activation records *what is owed*,
        which is none of the four things a derived obligation may not own (verdict, validity,
        freshness, done), so writing it into the authority stream would misstate its status.
        It is found by ``event_type``, the same lane the ``STATE`` bookkeeping rows already use.
        """
        rows = self.connection.execute(
            "SELECT e.payload_json FROM events e JOIN runs r ON r.run_id = e.run_id"
            " WHERE e.event_type = 'OBLIGATION_ACTIVATED' AND r.task_id = ? ORDER BY e.sequence",
            (task_id,),
        ).fetchall()
        return [
            payload
            for payload in (json.loads(row["payload_json"]) for row in rows)
            if payload.get("authority_digest") == authority_digest
        ]

    def record_obligation_activation(self, run_id: str, *, event_id: str, payload: dict) -> bool:
        """Append one activation. ``False`` means it was already there -- the replay case.

        The id comes from the demand's structure rather than from this process, so a resumed
        segment collides here instead of adding a row: crashing cannot grow the cap ledger.
        """
        self._ensure_run(run_id)
        try:
            with self.connection:
                self.connection.execute(
                    "INSERT INTO events(run_id, event_id, event_type, payload_json, created_at)"
                    " VALUES (?, ?, 'OBLIGATION_ACTIVATED', ?, ?)",
                    (run_id, event_id, json.dumps(payload, sort_keys=True), _now()),
                )
        except sqlite3.IntegrityError:
            return False
        return True

    def record_starting(self, run_id: str, plan: ExecutionPlan) -> None:
        self._ensure_run(run_id)
        with self.connection:
            self._append_event(
                run_id,
                "INVOCATION_STARTING",
                {
                    "invocation_id": plan.invocation_id,
                    "tool": plan.tool,
                    "plan_digest": plan.plan_digest,
                    "plan": plan.model_dump(mode="json"),
                    "status": "STARTING",
                },
            )

    def record_observation(self, run_id: str, observation: Observation) -> None:
        self._ensure_run(run_id)
        with self.connection:
            self._append_event(run_id, "OBSERVATION", observation.model_dump(mode="json"))

    def record_in_history_update(self, run_id: str, *, field: str, payload, reason: str) -> None:
        """Durable fact for one in-history field migration (WP09, UPG10.1).

        The recovery route back into the same compiled state: a resumed runner
        replays these events into ``ContextCompiler.queue_update`` IN ORDER, so
        the rebuilt request projection hashes identically to the original. The
        payload is the already-escaped content delivered to the model -- the
        store never sees credentials because callers only queue whitelisted
        memory/instruction fields.
        """
        self._ensure_run(run_id)
        with self.connection:
            self._append_event(
                run_id,
                "IN_HISTORY_UPDATE",
                {"field": field, "reason": reason, "payload": payload},
            )

    def in_history_updates(self, run_id: str) -> list:
        """Ordered replay of this run's in-history migrations (WP09)."""
        self._ensure_run(run_id)
        rows = self.connection.execute(
            "SELECT payload_json FROM events WHERE run_id = ? AND event_type = 'IN_HISTORY_UPDATE' ORDER BY sequence",
            (run_id,),
        ).fetchall()
        return [json.loads(row["payload_json"]) for row in rows]

    def record_provider_response(self, run_id: str, response: ProviderResponse) -> None:
        self._ensure_run(run_id)
        with self.connection:
            self._append_event(
                run_id,
                "PROVIDER_RESPONSE",
                {
                    "decision_kind": response.decision.kind,
                    "tool_name": response.decision.name,
                    "criterion_ids": list((response.decision.criterion_evidence_refs or {}).keys()),
                    "evidence_ref_counts": {key: len(value) for key, value in (response.decision.criterion_evidence_refs or {}).items()},
                    "rationale_length": len(response.decision.rationale or ""),
                    "request_id": response.request_id,
                    "usage": response.usage,
                    "finish_reason": response.finish_reason,
                    "provider_error_class": response.provider_error_class,
                    "retryable": response.retryable,
                    "safe_retry_metadata": response.safe_retry_metadata,
                },
            )

    def record_provider_error(self, run_id: str, error: Exception) -> None:
        self._ensure_run(run_id)
        with self.connection:
            self._append_event(
                run_id,
                "PROVIDER_ERROR",
                {
                    "error_class": getattr(error, "error_class", type(error).__name__),
                    "status_code": getattr(error, "status_code", None),
                    "retryable": bool(getattr(error, "retryable", False)),
                    "safe_retry_metadata": getattr(error, "safe_retry_metadata", {}),
                    "request_id": getattr(error, "request_id", None),
                },
            )

    def record_request_header(self, run_id: str, header: dict, lineage: dict) -> None:
        """H-PRE HP1: durable, secret-free request identity + prefix lineage.

        Observational only -- recorded before the provider call so a failed or
        protocol-violating request still has a traceable identity.
        """
        self._ensure_run(run_id)
        with self.connection:
            self._append_event(run_id, "REQUEST_HEADER", {"header": header, "lineage": lineage})

    def record_verification_routing(self, run_id: str, audit: dict) -> None:
        """I1: durable trace of requested vs effective tool for a command that
        matched a declared VerificationCheck."""
        self._ensure_run(run_id)
        with self.connection:
            self._append_event(run_id, "VERIFICATION_ROUTING", audit)

    def record_verification(self, run_id: str, report_ref: str, report: VerificationReport) -> None:
        self._ensure_run(run_id)
        with self.connection:
            self._append_event(run_id, "VERIFICATION", {"report_ref": report_ref, "report": report.model_dump(mode="json")})

    # --- PW-5.1 (SESSION_TREE): lineage ------------------------------------

    def record_lineage(self, run_id: str, *, parent_run_id: str, fork_event_id: str, fork_kind: str) -> None:
        """Record that ``run_id`` was forked from ``parent_run_id`` at one event.

        Refuses an unknown parent, an unknown anchor event, and an anchor that
        does not belong to the parent -- a fork whose anchor the parent never
        produced would be a lineage claim with no fact behind it.
        """
        if not self._run_exists(run_id):
            raise ValueError(f"run {run_id!r} does not exist")
        if not self._run_exists(parent_run_id):
            raise ValueError(f"parent run {parent_run_id!r} does not exist")
        exists = self.connection.execute(
            "SELECT 1 FROM events WHERE run_id=? AND event_id=?", (parent_run_id, fork_event_id)
        ).fetchone()
        if exists is None:
            raise ValueError(
                f"fork anchor {fork_event_id!r} is not an event of parent run {parent_run_id!r}"
            )
        if run_id == parent_run_id:
            raise ValueError("a run cannot fork from itself")
        with self.connection:
            self.connection.execute(
                "INSERT OR REPLACE INTO run_lineage(run_id, parent_run_id, fork_event_id, fork_kind, created_at)"
                " VALUES (?, ?, ?, ?, ?)",
                (run_id, parent_run_id, fork_event_id, str(fork_kind), _now()),
            )

    def lineage_of(self, run_id: str) -> dict | None:
        """The lineage row for one run, or None for a root run."""
        row = self.connection.execute(
            "SELECT run_id, parent_run_id, fork_event_id, fork_kind, created_at"
            " FROM run_lineage WHERE run_id=?", (run_id,)
        ).fetchone()
        return dict(row) if row is not None else None

    def lineage_chain(self, run_id: str) -> list[str]:
        """Root -> ... -> ``run_id``. Cycle-free by construction (a parent exists)."""
        chain = [run_id]
        current = run_id
        seen = {run_id}
        while True:
            row = self.lineage_of(current)
            if row is None:
                break
            parent = row["parent_run_id"]
            if parent in seen:  # pragma: no cover - defensive
                raise ValueError("lineage cycle detected")
            seen.add(parent)
            chain.append(parent)
            current = parent
        return list(reversed(chain))

    def events(self, run_id: str) -> list[dict]:
        """Ordered event list for a run (used by the product surface to replay
        progress without touching SQLite directly)."""
        self._ensure_run(run_id)
        rows = self.connection.execute(
            "SELECT event_type, payload_json, created_at FROM events WHERE run_id = ? ORDER BY sequence",
            (run_id,),
        ).fetchall()
        return [
            {"event_type": row["event_type"], "payload": json.loads(row["payload_json"]), "created_at": row["created_at"]}
            for row in rows
        ]

    def export_jsonl(self, run_id: str, destination: Path) -> None:
        self._ensure_run(run_id)
        rows = self.connection.execute(
            "SELECT sequence, event_id, event_type, payload_json, created_at FROM events WHERE run_id = ? ORDER BY sequence",
            (run_id,),
        ).fetchall()
        destination.parent.mkdir(parents=True, exist_ok=True)
        temp = destination.with_suffix(destination.suffix + ".tmp")
        with temp.open("w", encoding="utf-8", newline="\n") as handle:
            for row in rows:
                handle.write(
                    json.dumps(
                        {
                            "schema_version": "v0.1",
                            "run_id": run_id,
                            "sequence": row["sequence"],
                            "event_id": row["event_id"],
                            "event_type": row["event_type"],
                            "created_at": row["created_at"],
                            "payload": json.loads(row["payload_json"]),
                        },
                        sort_keys=True,
                        ensure_ascii=False,
                    )
                    + "\n"
                )
        temp.replace(destination)

    def _run_exists(self, run_id: str) -> bool:
        row = self.connection.execute("SELECT 1 FROM runs WHERE run_id = ?", (run_id,)).fetchone()
        return row is not None

    def _ensure_run(self, run_id: str) -> None:
        row = self.connection.execute("SELECT 1 FROM runs WHERE run_id = ?", (run_id,)).fetchone()
        if row is None:
            raise KeyError(run_id)

    def _append_event(self, run_id: str, event_type: str, payload: dict[str, Any]) -> None:
        self.connection.execute(
            "INSERT INTO events(run_id, event_id, event_type, payload_json, created_at) VALUES (?, ?, ?, ?, ?)",
            (run_id, f"evt-{uuid.uuid4().hex}", event_type, json.dumps(payload, sort_keys=True), _now()),
        )

    # -- typed events (WP-03a contract, persisted append-only) ------------------

    def append_event(self, envelope: EventEnvelope) -> int:
        """Persist a validated typed event. Returns its sequence number.

        The legacy ``_append_event`` path is untouched: the typed columns are nullable
        so both vocabularies share one table and one ordering, which is what makes a
        correlation chain span the old and new events instead of being split in two.
        """
        self._ensure_run(envelope.run_id or "")
        with self.connection:
            cursor = self.connection.execute(
                "INSERT INTO events(run_id, event_id, event_type, payload_json, created_at, correlation_id, kind, schema_version)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    envelope.run_id,
                    envelope.event_id,
                    envelope.kind.value,
                    json.dumps(envelope.payload, sort_keys=True),
                    envelope.occurred_at,
                    envelope.correlation_id,
                    envelope.kind.value,
                    envelope.schema_version,
                ),
            )
        return int(cursor.lastrowid)

    def typed_events(self, run_id: str, *, correlation_id: str | None = None) -> list[dict]:
        """Typed events only, oldest first, optionally narrowed to one correlation chain."""
        self._ensure_run(run_id)
        query = "SELECT sequence, kind, correlation_id, schema_version, payload_json, created_at FROM events WHERE run_id = ? AND kind IS NOT NULL"
        params: list[Any] = [run_id]
        if correlation_id is not None:
            query += " AND correlation_id = ?"
            params.append(correlation_id)
        query += " ORDER BY sequence"
        return [
            {
                "sequence": row["sequence"],
                "kind": row["kind"],
                "correlation_id": row["correlation_id"],
                "schema_version": row["schema_version"],
                "payload": json.loads(row["payload_json"]),
                "created_at": row["created_at"],
            }
            for row in self.connection.execute(query, params).fetchall()
        ]

    # -- pull-based follow (ADR-0053 G1) ----------------------------------------

    def follow(self, run_id: str, *, after_sequence: int = -1, limit: int = 500) -> FollowPage:
        """One pull of everything this run recorded past ``after_sequence``.

        The cursor is the existing ``events.sequence``; this adds no table, no channel and
        no buffer. The log **is** the buffer, which is what lets a follower in one process
        observe a writer in another -- a push listener cannot cross that boundary, and the
        gap this closes is exactly "the CLI cannot see the GUI's run".

        Two measured properties of this database shape the implementation, and both are
        load-bearing rather than stylistic:

        * **``sequence`` is not dense.** ``AUTOINCREMENT`` does not reuse an id, so deleting
          the last row and inserting again yields e.g. ``[1, 2, 4]`` -- a real hole. Gap-free
          delivery here means "every row past the cursor, in order, was delivered", which
          follows only from the caller re-querying ``> cursor`` forever. It does NOT follow
          from adjacency, so no ``next == last + 1`` check exists anywhere in this method:
          such a check would report a hole where there is none and could stop a follower.

        * **``journal_mode`` is ``delete``**, and an OPEN read transaction blocks the writer
          (measured: ``OperationalError: database is locked`` on the writer's commit). A slow
          follower must never be able to stall the single writer, so this method holds **no**
          transaction: each statement is a short implicit read that releases its lock when it
          returns. The cursor-re-query is the only authority; any wake-up hint a caller adds
          later may be dropped without losing events.

        ``after_sequence`` defaults to ``-1`` so a first call means "from the beginning"
        rather than "from row 0", which a real sequence of 0 would conflate.

        A run that does not exist raises ``KeyError`` -- the same loud failure as the other
        readers here. Returning an empty page would state "this run recorded nothing", which
        is a different fact from "this run does not exist", and a caller cannot tell them apart.
        """
        if limit < 1:
            raise ValueError(f"limit must be at least 1, got {limit}")
        # One run lookup, no transaction. Also the unknown-run loud failure.
        self._ensure_run(run_id)
        # limit + 1 rows: the extra one answers has_more without a second statement.
        rows = self.connection.execute(
            "SELECT sequence, event_id, event_type, kind, correlation_id, schema_version,"
            " payload_json, created_at FROM events WHERE run_id = ? AND sequence > ?"
            " ORDER BY sequence LIMIT ?",
            (run_id, after_sequence, limit + 1),
        ).fetchall()
        has_more = len(rows) > limit
        page = rows[:limit]
        # Watermark from the same read as the page, and COALESCE so that "no rows" reads as
        # "no events" rather than as None. The unknown run never reaches here.
        watermark_row = self.connection.execute(
            "SELECT COALESCE(MAX(sequence), -1) AS watermark FROM events WHERE run_id = ?",
            (run_id,),
        ).fetchone()
        watermark = int(watermark_row["watermark"])
        events = [
            {
                "sequence": int(row["sequence"]),
                "event_id": row["event_id"],
                # ``kind`` is NULL for the nine legacy event types (e.g. RUN_CREATED written
                # by create_run). Legacy rows are delivered too -- filtering them out here
                # would silently drop history that ``events()`` still returns.
                "event_type": row["event_type"],
                "kind": row["kind"],
                "correlation_id": row["correlation_id"],
                "schema_version": row["schema_version"],
                "payload": json.loads(row["payload_json"]),
                "created_at": row["created_at"],
            }
            for row in page
        ]
        # An empty page keeps the caller's cursor. Falling back to 0 would rewind the
        # follower to the start of the log every time it polled an idle run.
        cursor = int(page[-1]["sequence"]) if page else int(after_sequence)
        return FollowPage(events=events, cursor=cursor, has_more=has_more, watermark=watermark)

    def search_events(
        self,
        run_id: str,
        query: str,
        *,
        case_sensitive: bool = False,
        limit: int = 100,
    ) -> list[dict]:
        """Literal, case-insensitive-by-default scan over one run's typed events (G4, ADR-0063).

        Scans EVERY event row of the run -- typed and the nine legacy kinds alike
        the extracted semantic text, NOT a ranked full-text query. The needle
        (legacy rows carry kind=None and event_type instead). The needle is matched against each
        event's serialized payload -- the whole of it, so a match names no field and promises no
        structure. Results are oldest first, capped by
        ``limit``. An empty needle matches nothing by definition (a scan for
        "everything" is what :meth:`typed_events` is for).
        """
        if not isinstance(query, str) or not query.strip():
            raise ValueError("query must be non-empty text")
        self._ensure_run(run_id)
        rows = self.connection.execute(
            "SELECT sequence, kind, event_type, correlation_id, schema_version, payload_json, created_at"
            " FROM events WHERE run_id = ? ORDER BY sequence",
            (run_id,),
        ).fetchall()
        needle = query.strip()
        if not case_sensitive:
            needle = needle.casefold()
        hits: list[dict] = []
        for row in rows:
            payload_text = row["payload_json"]
            haystack = payload_text if case_sensitive else payload_text.casefold()
            if needle in haystack:
                hits.append(
                    {
                        "sequence": row["sequence"],
                        "kind": row["kind"],
                        "event_type": row["event_type"],
                        "correlation_id": row["correlation_id"],
                        "schema_version": row["schema_version"],
                        "payload": json.loads(row["payload_json"]),
                        "created_at": row["created_at"],
                    }
                )
                if len(hits) >= limit:
                    break
        return hits
    # -- the authority chain (ADR-0040 P4-B) ------------------------------------

    def event_by_id(self, event_id: str) -> dict | None:
        """One row by its deterministic id, or ``None`` when nothing carries it.

        The writer needs this to tell a replay apart from a conflict: the same id with the
        same content is the same decision retried, the same id with different content is
        somebody overwriting what a human decided. Only the stored payload can say which.
        """
        row = self.connection.execute(
            "SELECT sequence, run_id, event_id, kind, correlation_id, payload_json, created_at"
            " FROM events WHERE event_id = ?",
            (event_id,),
        ).fetchone()
        if row is None:
            return None
        return {
            "sequence": row["sequence"],
            "run_id": row["run_id"],
            "event_id": row["event_id"],
            "kind": row["kind"],
            "correlation_id": row["correlation_id"],
            "payload": json.loads(row["payload_json"]),
            "created_at": row["created_at"],
        }

    def authority_events(self, task_id: str) -> list[dict]:
        """Every proposal and acceptance this task ever recorded, oldest first.

        Keyed through ``runs.task_id`` rather than a new column: an authority event does
        belong to a run (the run that raised the proposal it accepts), and joining through
        the existing foreign key is why the events table needed no migration for this
        feature. A task's effective authority is derived from these rows on demand, so no
        second "current authority" record exists to drift out of agreement with them.

        A v1 database is asked first because it is the honest case: a pre-typed log
        recorded no typed events, so the answer is "none" rather than an SQL error about a
        column that was not invented yet.
        """
        if self.schema_version() < 2:
            return []
        rows = self.connection.execute(
            "SELECT e.sequence, e.run_id, e.event_id, e.kind, e.correlation_id, e.payload_json, e.created_at"
            " FROM events e JOIN runs r ON r.run_id = e.run_id"
            " WHERE r.task_id = ? AND e.kind IN ('CRITERION_PROPOSED', 'CRITERION_ACCEPTED')"
            " ORDER BY e.sequence",
            (task_id,),
        ).fetchall()
        return [
            {
                "sequence": row["sequence"],
                "run_id": row["run_id"],
                "event_id": row["event_id"],
                "kind": row["kind"],
                "correlation_id": row["correlation_id"],
                "payload": json.loads(row["payload_json"]),
                "created_at": row["created_at"],
            }
            for row in rows
        ]

    # -- tool invocations ------------------------------------------------------

    def record_tool_invocation(self, run_id: str, settlement, *, correlation_id: str) -> None:
        """Upsert one settlement record. Repeated calls for one invocation update it.

        The row count is the invariant the brief's acceptance names: N intents written
        means N rows, because the primary key is the invocation and an update is not a
        second call.
        """
        self._ensure_run(run_id)
        with self.connection:
            self.connection.execute(
                """
                INSERT INTO tool_invocations(
                    invocation_id, run_id, correlation_id, tool, effect_class, args_digest,
                    state, authorization_decision, outcome, outcome_reason, intent_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(invocation_id) DO UPDATE SET
                    state = excluded.state,
                    authorization_decision = excluded.authorization_decision,
                    outcome = excluded.outcome,
                    outcome_reason = excluded.outcome_reason,
                    updated_at = excluded.updated_at
                """,
                (
                    settlement.invocation_id,
                    run_id,
                    correlation_id,
                    settlement.tool,
                    settlement.effect_class.value,
                    settlement.args_digest,
                    settlement.state.value,
                    settlement.authorization_decision,
                    settlement.outcome,
                    settlement.outcome_reason,
                    _now(),
                    _now(),
                ),
            )

    def tool_invocations(self, run_id: str) -> list[dict]:
        self._ensure_run(run_id)
        rows = self.connection.execute(
            "SELECT * FROM tool_invocations WHERE run_id = ? ORDER BY intent_at, invocation_id",
            (run_id,),
        ).fetchall()
        return [dict(row) for row in rows]

    # -- run segments ----------------------------------------------------------

    def open_segment(self, run_id: str, *, generation: int, lease) -> None:
        """Record that a segment started, with the lease that authorises it.

        A segment without a lease owner would be an execution nobody is accountable
        for, so the lease is not optional here.
        """
        self._ensure_run(run_id)
        with self.connection:
            self.connection.execute(
                """
                INSERT INTO run_segments(run_id, generation, lease_id, lease_owner, lease_heartbeat_at, opened_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(run_id, generation) DO UPDATE SET
                    lease_id = excluded.lease_id,
                    lease_owner = excluded.lease_owner,
                    lease_heartbeat_at = excluded.lease_heartbeat_at,
                    closed_at = NULL,
                    close_reason = NULL
                """,
                (
                    run_id,
                    generation,
                    getattr(lease, "lease_id", None),
                    getattr(lease, "owner", None),
                    float(getattr(lease, "heartbeat_at", 0.0)),
                    _now(),
                ),
            )

    def close_segment(self, run_id: str, *, generation: int, reason: str) -> None:
        self._ensure_run(run_id)
        with self.connection:
            self.connection.execute(
                "UPDATE run_segments SET closed_at = ?, close_reason = ? WHERE run_id = ? AND generation = ? AND closed_at IS NULL",
                (_now(), reason, run_id, generation),
            )

    def segments(self, run_id: str) -> list[dict]:
        self._ensure_run(run_id)
        rows = self.connection.execute(
            "SELECT * FROM run_segments WHERE run_id = ? ORDER BY generation",
            (run_id,),
        ).fetchall()
        return [dict(row) for row in rows]

    def resume_generation(self, run_id: str) -> int:
        """How many segments this run has opened. 0 for a run that never executed."""
        self._ensure_run(run_id)
        row = self.connection.execute(
            "SELECT COALESCE(MAX(generation), 0) AS g FROM run_segments WHERE run_id = ?",
            (run_id,),
        ).fetchone()
        return int(row["g"])
