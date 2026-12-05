"""Memory MVP: L0 working / L1 hot project / L2 episodic with SQLite FTS.

Design principles (from the productization mandate):

- Memory owns **no truth authority**. A record is questionable evidence or context,
  never a fact. Nothing in the verifier, oracle, or gateway reads memory.
- New evidence can supersede old memory; superseded and expired records are kept for
  provenance but are **never** returned by active recall, so stale memory cannot
  silently enter a high-confidence context.
- Every record carries provenance: id, scope, source, created_at, last_confirmed,
  confidence, status. A memory without provenance is not a memory, it is a rumor.

Layers:

    L0  WorkingMemory    in-process, per-run, never persisted
    L1  HotProjectMemory persisted small set per project; may enter the Z1 session
                         snapshot (stable bytes per content), never touches Z0
    L2  EpisodicMemory   SQLite + FTS5 full-text recall; feeds Z3 dynamic references

Deliberately NOT here: vector/embedding memory, memory agents, Hermes runtime
nesting, auto-promotion between layers.
"""

from __future__ import annotations

import json
import sqlite3
import time
from dataclasses import dataclass, field
from pathlib import Path
from uuid import uuid4

STATUSES = ("active", "superseded", "expired")


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())


@dataclass
class MemoryRecord:
    id: str
    content: str
    scope: str                 # e.g. "project:veritas", "task:task-1", "global"
    source: str                # provenance: who/what produced it ("agent", "user:...", "tool:read_file")
    created_at: str
    last_confirmed: str
    confidence: float          # 0.0 - 1.0
    status: str = "active"     # active | superseded | expired
    superseded_by: str | None = None

    def to_json(self) -> dict:
        return self.__dict__.copy()


def _row_to_record(row: sqlite3.Row) -> MemoryRecord:
    return MemoryRecord(**{key: row[key] for key in row.keys()})


def _validate_confidence(confidence: float) -> float:
    """The single confidence invariant, enforced at EVERY lifecycle entry point.

    remember / correct / supersede all funnel through here: no API may write a
    record whose confidence escapes [0, 1].
    """
    if not isinstance(confidence, (int, float)) or isinstance(confidence, bool):
        raise ValueError("confidence must be a number")
    if not 0.0 <= confidence <= 1.0:
        raise ValueError("confidence must be within [0, 1]")
    return float(confidence)


class _MemoryBase:
    """Shared lifecycle: correct / supersede / expire / active recall."""

    def _connect(self) -> sqlite3.Connection:
        raise NotImplementedError

    def _record(self, memory_id: str) -> MemoryRecord | None:
        with self._connect() as connection:  # noqa: BKS001 -- see subclasses
            connection.row_factory = sqlite3.Row
            row = connection.execute("SELECT * FROM memories WHERE id = ?", (memory_id,)).fetchone()
            return _row_to_record(row) if row else None

    def correct(self, memory_id: str, content: str, *, confidence: float | None = None) -> MemoryRecord:
        """Correct a record in place: the content was wrong, now it is right.

        last_confirmed moves to now; confidence may be raised. The record keeps its
        identity -- correction is not supersession.
        """
        if confidence is not None:
            confidence = _validate_confidence(confidence)
        record = self._record(memory_id)
        if record is None:
            raise KeyError(memory_id)
        if record.status != "active":
            raise ValueError(f"cannot correct a {record.status} memory")
        with self._connect() as connection:
            connection.execute(
                "UPDATE memories SET content = ?, last_confirmed = ?, confidence = COALESCE(?, confidence) WHERE id = ?",
                (content, _now(), confidence, memory_id),
            )
        updated = self._record(memory_id)
        assert updated is not None
        return updated

    def supersede(self, memory_id: str, new_content: str, *, source: str, confidence: float) -> MemoryRecord:
        """New evidence replaces old evidence. The old record survives, marked
        superseded and pointing at its replacement -- history is never rewritten."""
        confidence = _validate_confidence(confidence)
        record = self._record(memory_id)
        if record is None:
            raise KeyError(memory_id)
        new_id = f"{memory_id}#v{(int(record.id.rsplit('#v', 1)[-1]) + 1) if '#v' in record.id else 2}"
        now = _now()
        replacement = MemoryRecord(
            id=new_id,
            content=new_content,
            scope=record.scope,
            source=source,
            created_at=now,
            last_confirmed=now,
            confidence=confidence,
        )
        with self._connect() as connection:
            connection.execute(
                "UPDATE memories SET status = 'superseded', superseded_by = ? WHERE id = ?",
                (new_id, memory_id),
            )
            connection.execute(
                "INSERT INTO memories (id, content, scope, source, created_at, last_confirmed, confidence, status, superseded_by)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, 'active', NULL)",
                (replacement.id, replacement.content, replacement.scope, replacement.source,
                 replacement.created_at, replacement.last_confirmed, replacement.confidence),
            )
        return replacement

    def expire(self, memory_id: str) -> MemoryRecord:
        """Mark a record expired: it stops being recalled but stays inspectable."""
        record = self._record(memory_id)
        if record is None:
            raise KeyError(memory_id)
        with self._connect() as connection:
            connection.execute("UPDATE memories SET status = 'expired' WHERE id = ?", (memory_id,))
        expired = self._record(memory_id)
        assert expired is not None
        return expired

    def active(self, scope: str | None = None) -> list[MemoryRecord]:
        """Active records only. Superseded/expired records are unreachable here --
        that is the enforcement of "stale memory must not silently enter context"."""
        query = "SELECT * FROM memories WHERE status = 'active'"
        params: tuple = ()
        if scope is not None:
            query += " AND scope = ?"
            params = (scope,)
        query += " ORDER BY confidence DESC, last_confirmed DESC, id ASC"
        with self._connect() as connection:
            connection.row_factory = sqlite3.Row
            return [_row_to_record(row) for row in connection.execute(query, params)]


class HotProjectMemory(_MemoryBase):
    """L1: a small, persisted set of active facts for one project."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._connection = sqlite3.connect(self.path)
        self._connection.row_factory = sqlite3.Row
        self._connection.execute(
            """CREATE TABLE IF NOT EXISTS memories (
                id TEXT PRIMARY KEY, content TEXT NOT NULL, scope TEXT NOT NULL,
                source TEXT NOT NULL, created_at TEXT NOT NULL, last_confirmed TEXT NOT NULL,
                confidence REAL NOT NULL, status TEXT NOT NULL, superseded_by TEXT)"""
        )
        self._connection.commit()

    def _connect(self) -> sqlite3.Connection:
        return self._connection

    def remember(self, content: str, *, scope: str, source: str, confidence: float, memory_id: str | None = None) -> MemoryRecord:
        confidence = _validate_confidence(confidence)
        memory_id = memory_id or f"l1-{int(time.time() * 1000)}-{len(self.active())}"
        now = _now()
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO memories (id, content, scope, source, created_at, last_confirmed, confidence, status, superseded_by)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, 'active', NULL)",
                (memory_id, content, scope, source, now, now, confidence),
            )
        record = self._record(memory_id)
        assert record is not None
        return record

    def snapshot_lines(self) -> list[str]:
        """The Z1-facing rendering: active records only, deterministic order.

        Highest confidence first, then most recently confirmed, then id -- so the
        same memory set always compiles to the same bytes.
        """
        return [f"[{record.source} conf={record.confidence:.2f}] {record.content}" for record in self.active()]

    def close(self) -> None:
        self._connection.close()


class EpisodicMemory(_MemoryBase):
    """L2: episodic records with FTS5 full-text recall."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._connection = sqlite3.connect(self.path)
        self._connection.row_factory = sqlite3.Row
        self._connection.execute(
            """CREATE TABLE IF NOT EXISTS memories (
                id TEXT PRIMARY KEY, content TEXT NOT NULL, scope TEXT NOT NULL,
                source TEXT NOT NULL, created_at TEXT NOT NULL, last_confirmed TEXT NOT NULL,
                confidence REAL NOT NULL, status TEXT NOT NULL, superseded_by TEXT)"""
        )
        self._connection.execute(
            """CREATE VIRTUAL TABLE IF NOT EXISTS memories_fts USING fts5(
                content, id UNINDEXED)"""
        )
        self._connection.commit()

    def _connect(self) -> sqlite3.Connection:
        return self._connection

    def remember(self, content: str, *, scope: str, source: str, confidence: float, memory_id: str | None = None) -> MemoryRecord:
        confidence = _validate_confidence(confidence)
        generated = not memory_id
        base_id = memory_id or f"l2-{int(time.time() * 1000)}-{content[:16]}"
        memory_id = base_id
        now = _now()
        statement = (
            "INSERT INTO memories (id, content, scope, source, created_at, last_confirmed, confidence, status, superseded_by)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, 'active', NULL)"
        )
        if generated:
            # Fast writes can share a millisecond and content prefix. Keep the
            # historical ID when free; SQLite arbitrates collisions atomically.
            statement += " ON CONFLICT(id) DO NOTHING"
        with self._connect() as connection:
            values = (content, scope, source, now, now, confidence)
            while connection.execute(statement, (memory_id, *values)).rowcount == 0:
                memory_id = f"{base_id}-{uuid4().hex}"
            connection.execute("INSERT INTO memories_fts (id, content) VALUES (?, ?)", (memory_id, content))
        record = self._record(memory_id)
        assert record is not None
        return record

    def recall(self, query: str, *, scopes: list[str], limit: int = 5) -> list[MemoryRecord]:
        """Full-text recall over active records, restricted to the allowed scopes.

        ``scopes`` is a REQUIRED explicit allow-list: automatic recall must never
        silently pull records across project or task boundaries. The SQL matches
        rows that are active AND whose scope is in the allow-list -- both
        conditions are enforced in the query, not in Python afterwards.

        This is deliberately not an ACL framework: one flat scope string per
        record ("task:t1", "project:v", "global") and an explicit allow-list per
        call. No complex permissions.

        The FTS index contains superseded/expired rows too; the status filter in
        the join is what keeps stale memory out of context. Supersession is
        propagated to the index by removing the old row's text from recall.
        """
        if not scopes:
            # an empty allow-list allows nothing -- that is the safe default, not
            # an error: the caller asked to recall from nothing
            return []
        with self._connect() as connection:
            connection.row_factory = sqlite3.Row
            # the user query is not FTS syntax: split it into word tokens and join
            # with AND, so characters like "-" cannot be read as operators while
            # still matching text where the words are not adjacent
            import re as _re

            tokens = _re.findall(r"\w+", query)
            match_query = " AND ".join(f'"{token}"' for token in tokens) if tokens else '""'
            scope_placeholders = ", ".join("?" for _ in scopes)
            rows = connection.execute(
                f"""SELECT m.* FROM memories_fts f
                   JOIN memories m ON m.id = f.id
                   WHERE memories_fts MATCH ? AND m.status = 'active'
                     AND m.scope IN ({scope_placeholders})
                   ORDER BY rank LIMIT ?""",
                (match_query, *scopes, limit),
            ).fetchall()
            return [_row_to_record(row) for row in rows]

    def _sync_index(self, memory_id: str) -> None:
        with self._connect() as connection:
            connection.execute("DELETE FROM memories_fts WHERE id = ?", (memory_id,))

    # override lifecycle so the FTS index cannot resurrect stale rows
    def expire(self, memory_id: str) -> MemoryRecord:
        record = super().expire(memory_id)
        self._sync_index(memory_id)
        return record

    def supersede(self, memory_id: str, new_content: str, *, source: str, confidence: float) -> MemoryRecord:
        replacement = super().supersede(memory_id, new_content, source=source, confidence=confidence)
        self._sync_index(memory_id)
        self._connection.execute("INSERT INTO memories_fts (id, content) VALUES (?, ?)", (replacement.id, replacement.content))
        self._connection.commit()
        return replacement

    def correct(self, memory_id: str, content: str, *, confidence: float | None = None) -> MemoryRecord:
        record = super().correct(memory_id, content, confidence=confidence)
        self._sync_index(memory_id)
        self._connection.execute("INSERT INTO memories_fts (id, content) VALUES (?, ?)", (memory_id, record.content))
        self._connection.commit()
        return record

    def close(self) -> None:
        self._connection.close()


@dataclass
class WorkingMemory:
    """L0: per-run scratch space. Never persisted, never enters L1/L2 directly."""

    notes: dict[str, str] = field(default_factory=dict)

    def add(self, key: str, content: str) -> None:
        self.notes[key] = content

    def get(self, key: str) -> str | None:
        return self.notes.get(key)

    def to_snapshot(self) -> list[str]:
        return [f"{key}: {value}" for key, value in sorted(self.notes.items())]


def memory_to_json(records: list[MemoryRecord]) -> str:
    return json.dumps([r.to_json() for r in records], ensure_ascii=False, sort_keys=True)
