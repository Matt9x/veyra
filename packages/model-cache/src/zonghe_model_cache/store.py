"""MC2 durable response CAS -- a local SQLite-backed content-addressed store.

This module is **private local state**. The database is deletable without changing any task truth,
and nothing in it is Runtime authoritative state, Core state, evidence, a ledger, or task state.

Scope of MC2 (deliberately narrow):

* constructing durable entries (delegated to `store_entry`);
* immutable content-addressed storage of entry bytes;
* an immutable request-key -> entry mapping;
* atomic commit, idempotent re-store, and conflict refusal;
* corruption detection that is **never** collapsed into MISS;
* manual invalidation (sticky, metadata-only);
* exact local lookup with full re-verification.

**Not implemented here, and not stubbed:** Runtime interception, provider avoidance, model-call
replacement, cache-hit replay, single-flight / leader-waiter coordination, provider prompt-cache
accounting, usage/cost telemetry, eviction or LRU policy, TTL, background cleanup, and any UI. There
is no Runtime import, no hook, and no provider call anywhere in this package.

**Authority invariant, permanent.** A `HIT` means only: *this exact request, under this contract
epoch and this workspace, previously produced this exact stored response, and the bytes still verify*.
`CACHE HIT != DONE != EVIDENCE != OBSERVATION != RECEIPT != AUTHORIZATION != CORE VERDICT`
"""

from __future__ import annotations

import json
import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from .canonical_json import canonical_json_bytes
from .request_identity import RequestIdentity, derive_identity
from .store_entry import (
    CACHEABLE_KINDS,
    STORE_FORMAT_VERSION,
    build_durable_entry,
    canonical_entry_bytes,
    canonical_key_material_bytes,
    entry_digest_of_bytes,
    key_locator_digest,
    response_digest,
    validate_durable_entry,
)
from .store_location import validate_store_location
from .store_errors import (
    EntryInvalid,
    KeyConflict,
    StoreCorruption,
    StoreError,
    StoreFormatIncompatible,
    StoreLocationRefused,
    StoreUnavailable,
)

__all__ = [
    "LookupOutcome",
    "LookupResult",
    "StoreResult",
    "DurableResponseStore",
]


@dataclass(frozen=True)
class StoreResult:
    """The outcome of a capture attempt.

    `status` is one of `STORED`, `IDEMPOTENT_SAME`. A conflicting capture raises `KeyConflict`
    instead of returning a status, because silently choosing a winner is exactly the behaviour the
    frozen contract forbids.
    """

    status: str
    entry_digest: str
    key_locator_digest: str


@dataclass(frozen=True)
class LookupResult:
    """The outcome of a local store lookup.

    Vocabulary is the frozen MC0 lookup set. It is **not connected to the Runtime** and performs no
    provider call: a `HIT` is a local storage fact, never an execution result.
    """

    outcome: str
    entry: dict[str, Any] | None = None
    entry_digest: str | None = None
    detail: str = ""

    @property
    def is_hit(self) -> bool:
        return self.outcome == "HIT"


class LookupOutcome:
    """The frozen lookup vocabulary. Constants only -- no behaviour, no authority."""

    MISS = "MISS"
    HIT = "HIT"
    STALE_BYPASS = "STALE_BYPASS"
    CORRUPT_REFUSAL = "CORRUPT_REFUSAL"
    INCOMPATIBLE_EPOCH = "INCOMPATIBLE_EPOCH"
    NON_CACHEABLE = "NON_CACHEABLE"


#: The store schema. `cas_entries` is append-only; `request_map` is insert-once.
_SCHEMA = (
    """
    CREATE TABLE IF NOT EXISTS store_meta (
        key   TEXT PRIMARY KEY,
        value TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS cas_entries (
        entry_digest    TEXT PRIMARY KEY,
        entry_bytes     BLOB NOT NULL,
        response_digest TEXT NOT NULL,
        created_at      TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS request_map (
        key_locator_digest TEXT PRIMARY KEY,
        key_bytes          BLOB NOT NULL,
        entry_digest       TEXT NOT NULL,
        invalidated        INTEGER NOT NULL DEFAULT 0,
        invalidated_reason TEXT,
        created_at         TEXT NOT NULL,
        FOREIGN KEY (entry_digest) REFERENCES cas_entries(entry_digest)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_request_map_entry ON request_map(entry_digest)",
)

#: Columns the open-time integrity check requires, per table.
_REQUIRED_COLUMNS = {
    "store_meta": {"key", "value"},
    "cas_entries": {"entry_digest", "entry_bytes", "response_digest", "created_at"},
    "request_map": {
        "key_locator_digest",
        "key_bytes",
        "entry_digest",
        "invalidated",
        "invalidated_reason",
        "created_at",
    },
}


def _utc_now() -> str:
    """RFC3339 UTC with a `Z` suffix, second precision."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class DurableResponseStore:
    """A local, content-addressed, durable response store.

    The constructor receives an **explicit trusted host path**. Product-global locations are
    deliberately not chosen here: that belongs to later Runtime integration and deployment work.

    Concurrency: one SQLite connection per store instance, opened per operation, with WAL enabled.
    SQLite transaction locking provides STORE integrity. That is not single-flight: MC2 never
    coordinates two callers into one upstream call, and never owns a request.
    """

    def __init__(
        self,
        path: str | Path,
        *,
        forbidden_roots: tuple[str | Path, ...] = (),
        crash_hook: Callable[[str], None] | None = None,
    ) -> None:
        self.path = Path(path)
        self._forbidden_roots = tuple(Path(r).resolve() for r in forbidden_roots)
        #: Test-only crash injection. `None` in production paths.
        self._crash_hook = crash_hook
        self._lock = threading.Lock()
        self._check_location()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    # -- location policy (MC2 section AT) --------------------------------------------

    def _check_location(self) -> None:
        """Refuse a store location that would put the cache where model-influenced code reaches it.

        Qualification requires a dedicated host-private root: not inside the Runtime checkout, not inside
        the Core checkout, and not inside the workspace under test. ACLs are never modified.

        The rule itself lives in `store_location.validate_store_location`, which resolves both the
        candidate and every forbidden root before comparing. That object-aware resolution is deliberate
        and is the OPPOSITE of the MC1 namespace rule: containment must survive a link alias, whereas
        namespace identity must not. Folding the two would be a security regression, so they stay
        separate implementations with separate justifications.
        """
        validate_store_location(self.path, self._forbidden_roots)

    # -- connection handling ---------------------------------------------------------

    def _connect(self) -> sqlite3.Connection:
        """Open a connection with the measured conservative settings.

        Every PRAGMA below was measured on this host before being adopted (MC2 section Y):
        `journal_mode=WAL` returns `wal`, `synchronous=FULL` reads back as 2, and
        `foreign_keys=ON` reads back as 1. None of these were copied because they sound safe.

        The durability requirement is asymmetric: losing a just-written entry is acceptable (a later
        MISS), while returning a partially trusted HIT is not. `synchronous=FULL` buys the second at
        the cost of the first.

        `journal_mode` is deliberately NOT set here: WAL is a *persistent property of the database
        file*, adopted once at initialization (see `_initialize`), so re-issuing it on every
        operation would re-pay a file-level pragma per call without changing the mode.
        `synchronous`, `foreign_keys` and `busy_timeout` are per-connection and are set every time.
        """
        try:
            connection = sqlite3.connect(str(self.path), timeout=30.0, isolation_level=None)
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute("PRAGMA busy_timeout=30000")
            return connection
        except sqlite3.DatabaseError as exc:
            raise self._translate(exc) from exc

    @staticmethod
    def _translate(exc: sqlite3.Error):
        """Map a driver exception into the typed local vocabulary.

        No raw `sqlite3` exception may cross the public API. "File is not a database" and similar
        structural failures are `STORE_CORRUPTION`; a corrupt file is never an empty cache.
        """
        text = str(exc).lower()
        corrupt_markers = (
            "not a database",
            "malformed",
            "corrupt",
            "encrypted",
            "no such table",
            "no such column",
            "database disk image is malformed",
        )
        if any(marker in text for marker in corrupt_markers):
            return StoreCorruption(f"store is structurally unusable: {type(exc).__name__}")
        return StoreUnavailable(f"store operation failed: {type(exc).__name__}")

    def _initialize(self) -> None:
        """Create or verify the store. An empty/new store may initialize; an incompatible non-empty one may not.

        **An already-initialized store is verified WITHOUT taking a write lock.** This matters more than
        it looks. The original implementation always ran `BEGIN IMMEDIATE` to apply `CREATE TABLE IF NOT
        EXISTS`, which means merely *opening* a store blocked whenever another process held an
        uncommitted write transaction -- and surfaced as `STORE_UNAVAILABLE`. Reading, by contrast, works
        fine during an open write transaction under WAL.

        So the defect was never about reader visibility; it was that the open path demanded a write lock
        it did not need. A store whose schema and format version already verify is now opened
        read-only, which is both correct and what makes deterministic pre-commit reader control
        possible: a reader can open a store while a writer is mid-transaction and observe the
        pre-commit state.
        """
        existed = self.path.exists() and self.path.stat().st_size > 0

        # Fast path: an already-initialized, format-verified store needs no write lock at all.
        if existed and self._schema_present() and self._format_is_readable():
            self._verify_schema()
            return

        # Slow path: genuinely new, or schema missing. Only here is a write transaction required.
        connection = self._connect()
        try:
            try:
                # WAL is a persistent file property: adopt it once, at creation/repair time, so the
                # per-operation connections opened by `_connect` inherit it without re-issuing it.
                connection.execute("PRAGMA journal_mode=WAL")
                connection.execute("BEGIN IMMEDIATE")
                for statement in _SCHEMA:
                    connection.execute(statement)
                self._verify_or_adopt_format(connection, existed)
                connection.execute("COMMIT")
            except sqlite3.DatabaseError as exc:
                try:
                    connection.execute("ROLLBACK")
                except sqlite3.Error:  # pragma: no cover - rollback of a dead transaction
                    pass
                raise self._translate(exc) from exc
        finally:
            connection.close()
        self._verify_schema()

    def _schema_present(self) -> bool:
        """True if every required table already exists, checked with a read-only query."""
        try:
            connection = self._connect()
        except StoreError:
            return False
        try:
            for table in _REQUIRED_COLUMNS:
                row = connection.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)
                ).fetchone()
                if row is None:
                    return False
            return True
        except sqlite3.DatabaseError as exc:
            raise self._translate(exc) from exc
        finally:
            connection.close()

    def _format_is_readable(self) -> bool:
        """True if the recorded store format matches this build. Raises on a mismatch.

        A mismatch keeps its FULL strength here: an unsupported format still fails closed, and does so
        before any write lock is requested. The fast path relaxes locking, not verification.
        """
        try:
            connection = self._connect()
        except StoreError:
            return False
        try:
            rows = connection.execute(
                "SELECT value FROM store_meta WHERE key = 'store_format_version'"
            ).fetchall()
            if not rows:
                return False
            self._check_format_record(str(rows[0][0]))
            return True
        except sqlite3.DatabaseError as exc:
            raise self._translate(exc) from exc
        finally:
            connection.close()

    @staticmethod
    def _check_format_record(recorded: str) -> None:
        """Raise `StoreFormatIncompatible` unless `recorded` names this build's format."""
        if not recorded.isdigit():
            raise StoreFormatIncompatible(
                "store_format_version is not a decimal integer", detail=recorded[:32]
            )
        if int(recorded) != STORE_FORMAT_VERSION:
            raise StoreFormatIncompatible(
                f"store format {recorded} is not supported by this build "
                f"(supports {STORE_FORMAT_VERSION}); no silent migration is performed",
                detail=f"recorded={recorded}",
            )

    def _verify_or_adopt_format(self, connection: sqlite3.Connection, existed: bool) -> None:
        """Check `store_format_version`; adopt it only for a store this call created.

        A non-empty store declaring an unknown format is refused outright. Silently recreating it, or
        silently migrating it, would both discard entries the operator still has.
        """
        rows = connection.execute("SELECT value FROM store_meta WHERE key = 'store_format_version'").fetchall()
        if not rows:
            # No version recorded. For a brand-new/empty store this is initialization; for an
            # existing store with content it means an unrecognized layout.
            if existed and self._has_content(connection):
                raise StoreFormatIncompatible(
                    "existing store has content but declares no store_format_version",
                    detail="refusing to reinterpret an unversioned populated store",
                )
            connection.execute(
                "INSERT INTO store_meta(key, value) VALUES (?, ?)",
                ("store_format_version", str(STORE_FORMAT_VERSION)),
            )
            connection.execute(
                "INSERT INTO store_meta(key, value) VALUES (?, ?)", ("created_at", _utc_now())
            )
            return

        self._check_format_record(str(rows[0][0]))

    @staticmethod
    def _has_content(connection: sqlite3.Connection) -> bool:
        for table in ("cas_entries", "request_map"):
            try:
                count = connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            except sqlite3.DatabaseError:
                return True
            if count:
                return True
        return False

    def _verify_schema(self) -> None:
        """Confirm every required table and column exists and foreign keys are enforced."""
        connection = self._connect()
        try:
            connection.execute("PRAGMA foreign_keys=ON")
            if connection.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
                raise StoreUnavailable("foreign key enforcement could not be enabled")
            for table, columns in _REQUIRED_COLUMNS.items():
                try:
                    info = connection.execute(f"PRAGMA table_info({table})").fetchall()
                except sqlite3.DatabaseError as exc:
                    raise self._translate(exc) from exc
                present = {row[1] for row in info}
                if not present:
                    raise StoreCorruption(f"required table {table!r} is missing")
                missing = columns - present
                if missing:
                    raise StoreCorruption(
                        f"table {table!r} is missing required columns", detail=", ".join(sorted(missing))
                    )
        finally:
            connection.close()

    # -- crash injection -------------------------------------------------------------

    def _maybe_crash(self, point: str) -> None:
        """Fire the crash hook if one is armed for `point`. Production stores have none."""
        if self._crash_hook is not None:
            self._crash_hook(point)

    # -- capture (write path) --------------------------------------------------------

    def capture(
        self,
        *,
        request: Mapping[str, Any],
        response: Mapping[str, Any],
        created_at: str | None = None,
        identity: RequestIdentity | None = None,
        origin_provider_usage: Mapping[str, Any] | None = None,
        origin_provider_request_id: str | None = None,
        runtime_head_at_capture: str | None = None,
        entry: Mapping[str, Any] | None = None,
    ) -> StoreResult:
        """Durably store one cacheable terminal response for one exact request identity.

        The whole capture is ONE transaction, in this order: insert the immutable CAS entry if it is
        absent, then insert the immutable request mapping. A crash before COMMIT publishes nothing; a
        crash after COMMIT leaves the mapping visible and a retry is idempotent.

        Ordering matters and is asserted by mutation M8: committing the mapping before the entry
        would let a reader observe a mapping whose entry does not exist yet.
        """
        if entry is None:
            # build_durable_entry validates the entry it constructs (response contract, cacheability,
            # frozen stored shape) and derives the identity through MC1 when none is supplied, so the
            # identity is derived exactly once here and the built entry is not re-validated.
            resolved_identity = identity if identity is not None else derive_identity(request)
            entry = build_durable_entry(
                request=request,
                response=response,
                created_at=created_at or _utc_now(),
                identity=resolved_identity,
                origin_provider_usage=origin_provider_usage,
                origin_provider_request_id=origin_provider_request_id,
                runtime_head_at_capture=runtime_head_at_capture,
            )
        else:
            # A caller-supplied entry is never trusted: same validation, same code.
            entry = validate_durable_entry(entry)
            resolved_identity = identity if identity is not None else derive_identity(request)

        key = _key_material(resolved_identity)
        locator = key_locator_digest(key)
        entry_bytes = canonical_entry_bytes(entry)
        digest = entry_digest_of_bytes(entry_bytes)

        self._maybe_crash("C1_before_transaction")

        with self._lock:
            connection = self._connect()
            try:
                connection.execute("BEGIN IMMEDIATE")

                # 1. CAS entry: immutable. Same digest + same bytes is idempotent; same digest +
                #    different bytes is a cryptographic contradiction, never a repair-by-overwrite.
                existing = connection.execute(
                    "SELECT entry_bytes FROM cas_entries WHERE entry_digest = ?", (digest,)
                ).fetchone()
                if existing is None:
                    connection.execute(
                        "INSERT INTO cas_entries(entry_digest, entry_bytes, response_digest, created_at) "
                        "VALUES (?, ?, ?, ?)",
                        (digest, entry_bytes, entry["response_digest"], entry["created_at"]),
                    )
                elif bytes(existing[0]) != entry_bytes:
                    raise StoreCorruption(
                        "CAS digest collision or tampering: same entry_digest, different bytes",
                        detail=f"entry_digest={digest[:16]}",
                    )

                self._maybe_crash("C2_after_cas_insert")

                # 2. Request mapping: insert-once, immutable.
                mapped = connection.execute(
                    "SELECT entry_digest FROM request_map WHERE key_locator_digest = ?", (locator,)
                ).fetchone()
                if mapped is None:
                    connection.execute(
                        "INSERT INTO request_map(key_locator_digest, key_bytes, entry_digest, invalidated, "
                        "invalidated_reason, created_at) VALUES (?, ?, ?, 0, NULL, ?)",
                        (locator, canonical_key_material_bytes(key), digest, _utc_now()),
                    )
                    status = "STORED"
                elif mapped[0] == digest:
                    # Idempotent re-store of the same entry. A pre-existing invalidation is NOT
                    # cleared here: invalidation is sticky in V1 (MC2 section AP), so an ordinary
                    # recapture cannot silently resurrect data an operator retired.
                    status = "IDEMPOTENT_SAME"
                else:
                    raise KeyConflict(
                        "this exact request key already maps to a different durable entry; the first "
                        "committed mapping is immutable (two provider calls may legitimately differ)",
                        detail=f"existing={mapped[0][:16]} attempted={digest[:16]}",
                    )

                self._maybe_crash("C3_after_map_insert")
                self._maybe_crash("C4_before_commit")
                connection.execute("COMMIT")
            except sqlite3.DatabaseError as exc:
                try:
                    connection.execute("ROLLBACK")
                except sqlite3.Error:  # pragma: no cover - transaction already dead
                    pass
                raise self._translate(exc) from exc
            except BaseException:
                try:
                    connection.execute("ROLLBACK")
                except sqlite3.Error:  # pragma: no cover - transaction already dead
                    pass
                raise
            finally:
                connection.close()

        self._maybe_crash("C5_after_commit")
        return StoreResult(status=status, entry_digest=digest, key_locator_digest=locator)

    # -- lookup (read path) ----------------------------------------------------------

    def lookup(
        self,
        request: Mapping[str, Any],
        *,
        identity: RequestIdentity | None = None,
    ) -> LookupResult:
        """Look one exact request up in this local store.

        The request is validated through MC1 and the key derived here, so a caller cannot mint a HIT
        by supplying arbitrary key bytes. Every integrity property of the mapping and the entry is
        re-verified on every read: the store does not vouch for itself.

        Corruption is reported as `CORRUPT_REFUSAL` and is **never** collapsed into `MISS`.
        """
        resolved = identity if identity is not None else derive_identity(request)
        key = _key_material(resolved)
        locator = key_locator_digest(key)

        with self._lock:
            connection = self._connect()
            try:
                row = connection.execute(
                    "SELECT key_bytes, entry_digest, invalidated, invalidated_reason FROM request_map "
                    "WHERE key_locator_digest = ?",
                    (locator,),
                ).fetchone()

                if row is None:
                    return LookupResult(outcome=LookupOutcome.MISS)

                # 1. Stored key bytes must decode and must EQUAL the requested key. The locator is an
                #    index; the semantic key remains the frozen five-field material.
                try:
                    stored_key = _decode_key_bytes(bytes(row["key_bytes"]))
                except (StoreError, ValueError) as exc:
                    return LookupResult(
                        outcome=LookupOutcome.CORRUPT_REFUSAL,
                        detail=f"stored key bytes do not decode: {type(exc).__name__}",
                    )
                if key_locator_digest(stored_key) != locator:
                    return LookupResult(
                        outcome=LookupOutcome.CORRUPT_REFUSAL,
                        detail="stored key bytes do not match their locator digest",
                    )
                if stored_key != key:
                    return LookupResult(
                        outcome=LookupOutcome.CORRUPT_REFUSAL,
                        detail="stored key material differs from the requested key",
                    )

                # 2. Epoch. Stored bytes are never reinterpreted under a different contract.
                if stored_key["cache_contract_epoch"] != key["cache_contract_epoch"]:
                    return LookupResult(
                        outcome=LookupOutcome.INCOMPATIBLE_EPOCH,
                        detail="stored and requested epochs differ",
                    )

                # 3. Manual invalidation is checked before content, so a retired entry reports
                #    STALE_BYPASS rather than HIT. Invalidation never touches CAS bytes.
                if row["invalidated"]:
                    return LookupResult(
                        outcome=LookupOutcome.STALE_BYPASS,
                        entry_digest=row["entry_digest"],
                        detail=str(row["invalidated_reason"] or ""),
                    )

                # 4. The referenced CAS entry must exist. Its absence is corruption, not a MISS:
                #    the mapping itself asserts an entry was committed.
                entry_row = connection.execute(
                    "SELECT entry_bytes FROM cas_entries WHERE entry_digest = ?",
                    (row["entry_digest"],),
                ).fetchone()
                if entry_row is None:
                    return LookupResult(
                        outcome=LookupOutcome.CORRUPT_REFUSAL,
                        detail="mapping references an entry that does not exist",
                    )

                stored_bytes = bytes(entry_row[0])

                # 5. The stored bytes themselves must hash to their entry_digest. Hashing the exact
                #    stored bytes -- not a re-serialization of the decoded document -- is what makes
                #    any byte mutation of the blob detectable.
                try:
                    entry_document = _decode_entry_bytes(stored_bytes)
                except (StoreError, ValueError) as exc:
                    return LookupResult(
                        outcome=LookupOutcome.CORRUPT_REFUSAL,
                        detail=f"stored entry bytes are not canonical JSON: {type(exc).__name__}",
                    )
                if entry_digest_of_bytes(stored_bytes) != row["entry_digest"]:
                    return LookupResult(
                        outcome=LookupOutcome.CORRUPT_REFUSAL,
                        detail="stored entry bytes do not hash to their entry_digest",
                    )

                # 6. Re-validate against the frozen stored contract.
                try:
                    validate_durable_entry(entry_document)
                except EntryInvalid as exc:
                    return LookupResult(
                        outcome=LookupOutcome.CORRUPT_REFUSAL,
                        detail=f"stored entry fails the frozen schema: {exc.message}",
                    )

                # 7. Recompute the semantic response digest from the stored payload.
                if response_digest(entry_document["semantic"]) != entry_document["response_digest"]:
                    return LookupResult(
                        outcome=LookupOutcome.CORRUPT_REFUSAL,
                        detail="stored response_digest does not match the stored semantic payload",
                    )

                # 8. Every identity field must agree with the requested key.
                mismatched = [
                    field
                    for field in (
                        "cache_contract_epoch",
                        "workspace_namespace",
                        "provider_id",
                        "model_id",
                        "request_digest",
                    )
                    if entry_document[field] != key[field]
                ]
                if mismatched:
                    return LookupResult(
                        outcome=LookupOutcome.CORRUPT_REFUSAL,
                        detail="stored entry identity fields disagree with the requested key",
                    )

                # 9. Frozen cacheability must still permit replay.
                if entry_document["semantic"]["kind"] not in CACHEABLE_KINDS:
                    return LookupResult(outcome=LookupOutcome.NON_CACHEABLE)

                return LookupResult(
                    outcome=LookupOutcome.HIT,
                    entry=entry_document,
                    entry_digest=row["entry_digest"],
                )
            except sqlite3.DatabaseError as exc:
                raise self._translate(exc) from exc
            finally:
                connection.close()

    # -- manual invalidation (tombstone metadata only) --------------------------------

    def invalidate(self, request: Mapping[str, Any], *, reason: str = "", identity: RequestIdentity | None = None) -> bool:
        """Manually invalidate the mapping for one exact request. Returns True if a mapping existed.

        Invalidation is **metadata only**. The immutable CAS entry is never rewritten -- the bytes
        remain, the mapping remains auditable, and the response digest still verifies. Only the
        lookup outcome changes, from `HIT` to `STALE_BYPASS`.

        There is no automatic TTL and no age policy: this is the only way an entry becomes stale.
        """
        resolved = identity if identity is not None else derive_identity(request)
        key = _key_material(resolved)
        if len(reason) > 512:
            raise StoreUnavailable("invalidation reason must be bounded local text (<= 512 chars)")

        with self._lock:
            connection = self._connect()
            try:
                connection.execute("BEGIN IMMEDIATE")
                cursor = connection.execute(
                    "UPDATE request_map SET invalidated = 1, invalidated_reason = ? "
                    "WHERE key_locator_digest = ?",
                    (reason, key_locator_digest(key)),
                )
                connection.execute("COMMIT")
                return cursor.rowcount > 0
            except sqlite3.DatabaseError as exc:
                try:
                    connection.execute("ROLLBACK")
                except sqlite3.Error:  # pragma: no cover
                    pass
                raise self._translate(exc) from exc
            finally:
                connection.close()

    # -- characterization (no policy) -------------------------------------------------

    def characterize(self) -> dict[str, Any]:
        """Report store size and orphan counts. Purely descriptive; no eviction semantics.

        MC2 deliberately implements no LRU, no LFU, no max-size pruning, and no background deletion.
        This method exists so an operator can *see* the store, not so anything can act on it.
        """
        with self._lock:
            connection = self._connect()
            try:
                entries = connection.execute("SELECT COUNT(*) FROM cas_entries").fetchone()[0]
                mappings = connection.execute("SELECT COUNT(*) FROM request_map").fetchone()[0]
                invalidated = connection.execute(
                    "SELECT COUNT(*) FROM request_map WHERE invalidated = 1"
                ).fetchone()[0]
                orphans = connection.execute(
                    "SELECT COUNT(*) FROM cas_entries e WHERE NOT EXISTS ("
                    "  SELECT 1 FROM request_map m WHERE m.entry_digest = e.entry_digest)"
                ).fetchone()[0]
                broken = connection.execute(
                    "SELECT COUNT(*) FROM request_map m WHERE NOT EXISTS ("
                    "  SELECT 1 FROM cas_entries e WHERE e.entry_digest = m.entry_digest)"
                ).fetchone()[0]
                return {
                    "path": str(self.path),
                    "store_format_version": STORE_FORMAT_VERSION,
                    "cas_entries": entries,
                    "request_mappings": mappings,
                    "invalidated_mappings": invalidated,
                    "orphan_entries": orphans,
                    "broken_mappings": broken,
                    "bytes": self.path.stat().st_size if self.path.exists() else 0,
                }
            except sqlite3.DatabaseError as exc:
                raise self._translate(exc) from exc
            finally:
                connection.close()


# -- module helpers ------------------------------------------------------------------


def _key_material(identity: RequestIdentity) -> dict[str, Any]:
    """The frozen five-field key, taken from the canonical request inside the identity."""
    request = identity.canonical_request
    return {
        "cache_contract_epoch": request["cache_contract_epoch"],
        "workspace_namespace": request["workspace_namespace"],
        "provider_id": request["provider_id"],
        "model_id": request["model_id"],
        "request_digest": identity.request_digest,
    }


def _load_strict(payload: bytes, what: str) -> dict[str, Any]:
    """Decode stored bytes as JSON, refusing duplicate object keys.

    A duplicate key is tampering evidence, never something to silently collapse: the canonical
    form stored by `capture` cannot contain one, so its presence means the bytes were rewritten.
    """
    def _no_duplicates(pairs):
        seen: dict[str, Any] = {}
        for name, value in pairs:
            if name in seen:
                raise ValueError(f"duplicate key in stored {what}")
            seen[name] = value
        return seen

    return json.loads(payload.decode("utf-8"), object_pairs_hook=_no_duplicates)


def _decode_key_bytes(payload: bytes) -> dict[str, Any]:
    """Strictly decode stored key bytes back into the frozen five-field key.

    Refuses duplicate keys and any field set other than the frozen five, so a tampered `key_bytes`
    column cannot smuggle in a different identity.
    """
    document = _load_strict(payload, "key bytes")
    expected = {
        "cache_contract_epoch",
        "workspace_namespace",
        "provider_id",
        "model_id",
        "request_digest",
    }
    if set(document) != expected:
        raise ValueError("stored key bytes do not carry exactly the frozen five fields")
    return document


def _decode_entry_bytes(payload: bytes) -> dict[str, Any]:
    """Strictly decode stored entry bytes. Duplicate keys are refused, never collapsed."""
    return _load_strict(payload, "entry bytes")
