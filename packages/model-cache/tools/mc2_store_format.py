"""Build the MC2 store format artifact: the physical storage contract, measured.

Records the schema, the adopted PRAGMAs (with their measured values), the digest domains, and the
immutability rules. This is the reference an operator or a future migration reads.
"""

from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from zonghe_model_cache import (  # noqa: E402
    ENTRY_DIGEST_DOMAIN,
    KEY_LOCATOR_DOMAIN,
    RESPONSE_DIGEST_DOMAIN,
    STORE_FORMAT_VERSION,
    DurableResponseStore,
)


def main() -> int:
    root = Path(tempfile.mkdtemp(prefix="mc2-format-"))
    store = DurableResponseStore(root / "cache.sqlite3")

    # Read PRAGMAs through the STORE'S OWN connection factory. `journal_mode` is a property of the
    # database file, but `synchronous` and `foreign_keys` are per-connection: a bare
    # `sqlite3.connect` would show defaults and the artifact would misreport the store. Using the
    # store's factory is the difference between documenting the store and documenting Python.
    connection = store._connect()
    try:
        schema = [
            row[0]
            for row in connection.execute(
                "SELECT sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY type, name"
            )
        ]
        pragmas = {
            "journal_mode": connection.execute("PRAGMA journal_mode").fetchone()[0],
            "synchronous": connection.execute("PRAGMA synchronous").fetchone()[0],
            "foreign_keys": connection.execute("PRAGMA foreign_keys").fetchone()[0],
            "auto_vacuum": connection.execute("PRAGMA auto_vacuum").fetchone()[0],
        }
    finally:
        connection.close()

    report = {
        "artifact": "MC2-STORE-FORMAT",
        "phase": "MC2",
        "store_format_version": STORE_FORMAT_VERSION,
        "cache_contract_epoch": 1,
        "distinction": (
            "STORE_FORMAT_VERSION is a PHYSICAL storage revision; CacheContractEpoch is a SEMANTIC",
            "interpretation identity. Changing indices or internal layout does not bump the epoch;",
            "changing what requests/responses MEAN does. Store-format changes require an explicit",
            "migration or a fail-closed incompatibility -- never a silent migration."
        ),
        "engine": "sqlite3",
        "sqlite_library_version": sqlite3.sqlite_version,
        "tables": {
            "store_meta": "key/value store metadata, including store_format_version and created_at",
            "cas_entries": "immutable content-addressed entry bytes, keyed by entry_digest",
            "request_map": "immutable request-key -> entry mapping plus invalidation metadata",
        },
        "pragmas": pragmas,
        "pragma_rationale": {
            "journal_mode=wal": "measured available on this host; concurrent readers with one writer",
            "synchronous=FULL": (
                "conservative durability. The requirement is asymmetric: losing a just-written entry",
                "after machine failure is acceptable (a later MISS), returning a partially trusted",
                "HIT is not."
            ),
            "foreign_keys=ON": "a mapping may not reference a missing entry; enforced by the engine",
        },
        "digest_domains": {
            "entry_digest": f"SHA256(ASCII({ENTRY_DIGEST_DOMAIN!r}) || 0x00 || canonical_entry_bytes)",
            "key_locator_digest": (
                f"SHA256(ASCII({KEY_LOCATOR_DOMAIN!r}) || 0x00 || canonical_cache_key_material_bytes)"
            ),
            "response_digest": (
                f"SHA256(ASCII({RESPONSE_DIGEST_DOMAIN!r}) || 0x00 || canonical semantic payload bytes)"
            ),
        },
        "digest_note": (
            "response_digest covers the SEMANTIC payload only. entry_digest covers the whole stored",
            "entry, so usage, provenance and created_at move the storage digest but never the semantic",
            "one. key_locator_digest indexes the frozen five-field CacheKeyMaterial; it does not",
            "replace or redefine MC1's request_digest."
        ),
        "immutability_rules": {
            "cas_entries": (
                "append-only. Same digest + same bytes is idempotent; same digest + different bytes is",
                "a cryptographic contradiction reported as corruption, never repaired by overwrite."
            ),
            "request_map": (
                "insert-once. No mapping -> insert; same entry -> IDEMPOTENT_SAME; different entry ->",
                "KEY_CONFLICT. Last-writer-wins is deliberately not implemented, because two provider",
                "calls for one exact request may legitimately differ."
            ),
            "invalidation": (
                "metadata only. CAS bytes are never rewritten; the mapping stays auditable; lookup",
                "returns STALE_BYPASS rather than HIT. Sticky in V1: an ordinary recapture does not",
                "clear it."
            ),
        },
        "excluded_by_design": {
            "eviction": "no LRU/LFU/max-size pruning",
            "ttl": "no automatic age policy; created_at is recorded only",
            "background_cleanup": "no daemon",
            "single_flight": "not implemented; SQLite locking is store integrity only",
            "telemetry": "not implemented",
            "export_or_sync": "no export, sharing, synchronization, promotion or backup surface",
        },
        "schema_sql": schema,
    }

    out = REPO_ROOT / "outputs" / "MC2-STORE-FORMAT.json"
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {out}")
    print(f"  store_format_version: {report['store_format_version']}")
    print(f"  pragmas: {report['pragmas']}")
    print(f"  schema statements: {len(schema)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
