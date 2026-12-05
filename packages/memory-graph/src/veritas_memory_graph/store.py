"""Store layer — the ONLY module that executes SQL.

Persistence contract (frozen):
- one owned sqlite3.Connection per MemoryGraph instance, opened at
  construction, check_same_thread=True, foreign_keys=ON, WAL for file DBs
- exactly three tables: claims, relations, claims_fts (no event/audit table)
- DB constraints are DEFENSIVE: the domain layer (contracts validation) is the
  primary typed-error surface; IntegrityErrors are translated only here, at
  the store boundary — provenance-shaped ones to ProvenanceRequiredError,
  everything else to StorageIntegrityError (Final Closure item 6).
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager

from veritas_memory_graph import contracts as C

_PROVENANCE_MARKERS = (
    "ck_claims_source",
    "ck_claims_source_ref",
    "ck_rel_provenance",
    "claims.source",
    "relations.provenance",
)


def _schema_statements(json1: bool) -> list:
    # Table-level constraints must come AFTER all column definitions (SQL
    # grammar), so the optional JSON-validity check is appended last.
    relations_json_check = (
        ",\n        CONSTRAINT ck_rel_provenance_json CHECK (json_valid(provenance))"
        if json1 else ""
    )
    return [
        """
        CREATE TABLE IF NOT EXISTS claims (
            id            TEXT PRIMARY KEY,
            content       TEXT NOT NULL CHECK (length(content) > 0),
            scope         TEXT NOT NULL,
            source        TEXT NOT NULL CONSTRAINT ck_claims_source CHECK (
                              source IN ('user','agent','tool','file',
                                         'benchmark','imported')),
            source_ref    TEXT NOT NULL CONSTRAINT ck_claims_source_ref CHECK (
                              length(source_ref) > 0),
            confidence    REAL NOT NULL CONSTRAINT ck_claims_confidence CHECK (
                              confidence >= 0.0 AND confidence <= 1.0),
            status        TEXT NOT NULL CONSTRAINT ck_claims_status CHECK (
                              status IN ('ACTIVE','SUPERSEDED','RETRACTED')),
            created_at    TEXT NOT NULL,
            observed_at   TEXT NOT NULL,
            last_confirmed_at TEXT,
            valid_from    TEXT,
            valid_until   TEXT,
            superseded_by TEXT,
            superseded_at TEXT,
            retracted_at  TEXT,
            metadata      TEXT NOT NULL DEFAULT '{}',
            CONSTRAINT ck_claims_interval CHECK (
                valid_from IS NULL OR valid_until IS NULL
                OR valid_from < valid_until)
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_claims_scope ON claims(scope, status)",
        "CREATE INDEX IF NOT EXISTS idx_claims_validity ON claims(valid_from, valid_until)",
        f"""
        CREATE TABLE IF NOT EXISTS relations (
            kind        TEXT NOT NULL CONSTRAINT ck_rel_kind CHECK (
                            kind IN ('SUPPORTS','CONTRADICTS','SUPERSEDES',
                                     'DERIVED_FROM','CAUSED_BY')),
            src_id      TEXT NOT NULL REFERENCES claims(id),
            dst_id      TEXT NOT NULL REFERENCES claims(id),
            c_src       TEXT NOT NULL,
            c_dst       TEXT NOT NULL,
            confidence  REAL,
            provenance  TEXT NOT NULL CONSTRAINT ck_rel_provenance CHECK (
                            length(provenance) > 0),
            created_at  TEXT NOT NULL,
            CONSTRAINT ck_rel_no_self CHECK (src_id <> dst_id),
            CONSTRAINT ck_rel_unique_edge UNIQUE (kind, c_src, c_dst)
            {relations_json_check}
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_rel_src ON relations(src_id, kind)",
        "CREATE INDEX IF NOT EXISTS idx_rel_dst ON relations(dst_id, kind)",
        """
        CREATE VIRTUAL TABLE IF NOT EXISTS claims_fts USING fts5(
            content, content='claims', content_rowid=rowid, tokenize='unicode61'
        )
        """,
        """
        CREATE TRIGGER IF NOT EXISTS claims_fts_ai AFTER INSERT ON claims BEGIN
            INSERT INTO claims_fts(rowid, content) VALUES (new.rowid, new.content);
        END
        """,
        """
        CREATE TRIGGER IF NOT EXISTS claims_fts_ad AFTER DELETE ON claims BEGIN
            INSERT INTO claims_fts(claims_fts, rowid, content)
                VALUES ('delete', old.rowid, old.content);
        END
        """,
        """
        CREATE TRIGGER IF NOT EXISTS claims_fts_au AFTER UPDATE ON claims BEGIN
            INSERT INTO claims_fts(claims_fts, rowid, content)
                VALUES ('delete', old.rowid, old.content);
            INSERT INTO claims_fts(rowid, content) VALUES (new.rowid, new.content);
        END
        """,
    ]


def _json1_supported() -> bool:
    try:
        probe = sqlite3.connect(":memory:")
        try:
            probe.execute("SELECT json_valid('{}')").fetchone()
            return True
        finally:
            probe.close()
    except sqlite3.Error:
        return False


def _translate_integrity_error(exc: sqlite3.IntegrityError, context: str) -> C.MemoryGraphError:
    msg = str(exc).lower()
    if any(marker in msg for marker in _PROVENANCE_MARKERS):
        return C.ProvenanceRequiredError(
            f"{context}: provenance constraint violated ({exc})"
        )
    return C.StorageIntegrityError(f"{context}: {exc}")


class Store:
    """Owns the SQLite connection and all SQL. Not thread-safe by contract."""

    def __init__(self, path: str = ":memory:"):
        self._conn = sqlite3.connect(path, check_same_thread=True)
        # Autocommit mode: transaction() (BEGIN IMMEDIATE..COMMIT) is the only
        # transaction mechanism; single statements auto-commit.
        self._conn.isolation_level = None
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys=ON")
        if path != ":memory:":
            self._conn.execute("PRAGMA journal_mode=WAL")
        self._json1 = _json1_supported()
        for stmt in _schema_statements(self._json1):
            self._conn.execute(stmt)
        self._conn.commit()

    # -- connection lifecycle ------------------------------------------------

    def close(self) -> None:
        self._conn.close()

    @property
    def json1_available(self) -> bool:
        return self._json1

    @contextmanager
    def transaction(self):
        """Atomic multi-statement unit (BEGIN IMMEDIATE .. COMMIT/ROLLBACK)."""
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self._conn.execute("ROLLBACK")
            raise
        else:
            self._conn.execute("COMMIT")

    # -- claims ---------------------------------------------------------------

    def insert_claim(self, claim: C.Claim) -> None:
        try:
            self._conn.execute(
                """INSERT INTO claims (
                       id, content, scope, source, source_ref, confidence,
                       status, created_at, observed_at, last_confirmed_at,
                       valid_from, valid_until, superseded_by, superseded_at,
                       retracted_at, metadata)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    claim.id, claim.content, claim.scope, claim.source.value,
                    claim.source_ref, claim.confidence, claim.status.value,
                    claim.created_at, claim.observed_at, claim.last_confirmed_at,
                    claim.valid_from, claim.valid_until, claim.superseded_by,
                    claim.superseded_at, claim.retracted_at,
                    json.dumps(claim.metadata, sort_keys=True),
                ),
            )
        except sqlite3.IntegrityError as exc:
            raise _translate_integrity_error(exc, f"insert_claim {claim.id}") from exc

    def get_claim_row(self, claim_id: str):
        return self._conn.execute(
            "SELECT * FROM claims WHERE id = ?", (claim_id,)
        ).fetchone()

    def update_claim(self, claim_id: str, **fields) -> None:
        allowed = {
            "status", "superseded_by", "superseded_at", "retracted_at",
            "last_confirmed_at", "valid_until",
        }
        bad = set(fields) - allowed
        if bad:
            raise C.StorageIntegrityError(f"fields not lifecycle-mutable: {bad}")
        sets = ", ".join(f"{k} = ?" for k in fields)
        try:
            cur = self._conn.execute(
                f"UPDATE claims SET {sets} WHERE id = ?",
                tuple(fields.values()) + (claim_id,),
            )
        except sqlite3.IntegrityError as exc:
            raise _translate_integrity_error(exc, f"update_claim {claim_id}") from exc
        if cur.rowcount != 1:
            raise C.UnknownClaimError(claim_id)

    def all_claim_rows(self):
        return self._conn.execute("SELECT * FROM claims ORDER BY id").fetchall()

    @staticmethod
    def row_to_claim(row: sqlite3.Row) -> C.Claim:
        return C.Claim(
            id=row["id"],
            content=row["content"],
            scope=row["scope"],
            source=C.Source(row["source"]),
            source_ref=row["source_ref"],
            confidence=row["confidence"],
            status=C.Status(row["status"]),
            created_at=row["created_at"],
            observed_at=row["observed_at"],
            last_confirmed_at=row["last_confirmed_at"],
            valid_from=row["valid_from"],
            valid_until=row["valid_until"],
            superseded_by=row["superseded_by"],
            superseded_at=row["superseded_at"],
            retracted_at=row["retracted_at"],
            metadata=json.loads(row["metadata"]),
        )

    # -- FTS -------------------------------------------------------------------

    def fts_search(self, fts_query: str):
        """Returns [(rowid, fts_rank)] ordered by bm25 ASC (lower = better)."""
        return self._conn.execute(
            "SELECT rowid, bm25(claims_fts) AS fts_rank "
            "FROM claims_fts WHERE claims_fts MATCH ? "
            "ORDER BY bm25(claims_fts) ASC, rowid ASC",
            (fts_query,),
        ).fetchall()

    def claims_by_ids(self, claim_ids):
        ids = list(claim_ids)
        if not ids:
            return []
        marks = ",".join("?" for _ in ids)
        return self._conn.execute(
            f"SELECT rowid, * FROM claims WHERE id IN ({marks})", ids
        ).fetchall()

    def claims_by_rowids(self, rowids):
        rids = list(rowids)
        if not rids:
            return []
        marks = ",".join("?" for _ in rids)
        return self._conn.execute(
            f"SELECT rowid, * FROM claims WHERE rowid IN ({marks})", rids
        ).fetchall()

    def rowid_of(self, claim_id: str):
        row = self._conn.execute(
            "SELECT rowid FROM claims WHERE id = ?", (claim_id,)
        ).fetchone()
        return row["rowid"] if row else None

    def fts_rowids(self):
        return [r["rowid"] for r in
                self._conn.execute("SELECT rowid FROM claims_fts").fetchall()]

    def fts_row_in_index(self, rowid: int, token: str) -> bool:
        """Probe the FTS INDEX (not the content table) for a rowid.

        External-content FTS5 tables route plain scans (SELECT rowid FROM
        claims_fts) through the content table, so those scans cannot detect
        index drift; only MATCH queries hit the index itself. Found during
        the M5 invariant probe."""
        row = self._conn.execute(
            "SELECT rowid FROM claims_fts WHERE claims_fts MATCH ? AND rowid = ?",
            (f'"{token}"', rowid),
        ).fetchone()
        return row is not None

    # -- relations ---------------------------------------------------------------

    def insert_relation(self, rel: C.Relation, c_src: str, c_dst: str) -> int:
        prov_json = json.dumps(rel.provenance.to_dict(), sort_keys=True)
        try:
            cur = self._conn.execute(
                """INSERT INTO relations (kind, src_id, dst_id, c_src, c_dst,
                                          confidence, provenance, created_at)
                   VALUES (?,?,?,?,?,?,?,?)""",
                (
                    rel.kind.value, rel.src_id, rel.dst_id, c_src, c_dst,
                    rel.confidence, prov_json, rel.created_at,
                ),
            )
            return cur.lastrowid
        except sqlite3.IntegrityError as exc:
            raise _translate_integrity_error(exc, "insert_relation") from exc

    def get_relation_by_pair(self, kind: str, c_src: str, c_dst: str):
        return self._conn.execute(
            "SELECT rowid, * FROM relations WHERE kind=? AND c_src=? AND c_dst=?",
            (kind, c_src, c_dst),
        ).fetchone()

    def relations_for(self, claim_id: str, kind: str | None = None):
        if kind is None:
            return self._conn.execute(
                "SELECT rowid, * FROM relations WHERE src_id=? OR dst_id=? "
                "ORDER BY created_at, rowid",
                (claim_id, claim_id),
            ).fetchall()
        return self._conn.execute(
            "SELECT rowid, * FROM relations WHERE (src_id=? OR dst_id=?) AND kind=? "
            "ORDER BY created_at, rowid",
            (claim_id, claim_id, kind),
        ).fetchall()

    def superseder_of(self, claim_id: str):
        """The single SUPERSEDES edge pointing INTO claim_id, if any."""
        return self._conn.execute(
            "SELECT rowid, * FROM relations WHERE kind='SUPERSEDES' AND dst_id=?",
            (claim_id,),
        ).fetchone()

    def all_relations(self, kind: str | None = None):
        if kind is None:
            return self._conn.execute(
                "SELECT rowid, * FROM relations ORDER BY rowid"
            ).fetchall()
        return self._conn.execute(
            "SELECT rowid, * FROM relations WHERE kind=? ORDER BY rowid", (kind,)
        ).fetchall()

    @staticmethod
    def row_to_relation(row: sqlite3.Row) -> C.Relation:
        prov = json.loads(row["provenance"])
        return C.Relation(
            kind=C.RelationKind(row["kind"]),
            src_id=row["src_id"],
            dst_id=row["dst_id"],
            confidence=row["confidence"],
            provenance=C.Provenance(
                source=C.Source(prov["source"]),
                source_ref=prov["source_ref"],
                note=prov.get("note"),
            ),
            created_at=row["created_at"],
            rowid=row["rowid"],
        )
