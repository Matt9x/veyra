"""MC2 family 16 -- the independent store verifier and its discrimination controls.

The verifier must be able to say NO. A green verifier proves nothing unless a planted fault makes it
red, so every control below pairs a clean store with a corrupted one.
"""

from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path

import pytest

from conftest import make_response, make_store_request

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "tests"))

from reference import store_verifier as verifier  # noqa: E402

from zonghe_model_cache import DurableResponseStore, build_durable_entry  # noqa: E402


def _populated(store_root) -> Path:
    """A store with one committed entry, returned by path."""
    path = store_root / "verify.sqlite3"
    store = DurableResponseStore(path)
    request = make_store_request()
    response = make_response()
    entry = build_durable_entry(request=request, response=response, created_at="2026-01-01T00:00:00Z")
    store.capture(request=request, response=response, entry=entry)
    return path


def test_hard_coded_sha256_vector_verifies() -> None:
    verifier.check_known_sha256_vector()


def test_verifier_is_independent_of_production_code() -> None:
    """The verifier must not import the code it verifies.

    Checked on the parsed AST rather than on text, because the module explains its independence in
    prose and a substring search would flag the explanation.
    """
    modules = verifier.imported_module_names()
    assert "zonghe_model_cache" not in modules, f"verifier imports production code: {modules}"
    names = verifier.referenced_names()
    for forbidden in ("build_durable_entry", "entry_digest", "response_digest", "key_locator_digest"):
        assert forbidden not in names, f"verifier references production function {forbidden!r}"


def test_independence_check_is_discriminating() -> None:
    planted = "from zonghe_model_cache import entry_digest\nx = entry_digest({})\n"
    assert "zonghe_model_cache" in verifier.imported_module_names(planted)
    assert "entry_digest" in verifier.referenced_names(planted)


def test_clean_store_verifies(store_root) -> None:
    report = verifier.verify_store(_populated(store_root))
    assert report["problems"] == [], report["problems"]
    assert report["checked"] == {"entries": 1, "mappings": 1}


def test_missing_store_is_reported_not_silently_green(store_root) -> None:
    report = verifier.verify_store(store_root / "does-not-exist.sqlite3")
    assert report["problems"], "a missing store must not verify as clean"


def test_verifier_detects_a_planted_entry_byte_mutation(store_root) -> None:
    """Discrimination control: mutate one entry byte, restore, require RED then GREEN."""
    path = _populated(store_root)
    assert verifier.verify_store(path)["problems"] == []

    connection = sqlite3.connect(str(path))
    try:
        original = bytes(connection.execute("SELECT entry_bytes FROM cas_entries").fetchone()[0])
        mutated = bytearray(original)
        mutated[len(mutated) // 2] ^= 0x01
        connection.execute("UPDATE cas_entries SET entry_bytes = ?", (bytes(mutated),))
        connection.commit()
    finally:
        connection.close()

    assert verifier.verify_store(path)["problems"], "verifier accepted a corrupted entry"

    connection = sqlite3.connect(str(path))
    try:
        connection.execute("UPDATE cas_entries SET entry_bytes = ?", (original,))
        connection.commit()
    finally:
        connection.close()
    assert verifier.verify_store(path)["problems"] == [], "restore did not return the store to GREEN"


def test_verifier_detects_a_planted_locator_mismatch(store_root) -> None:
    path = _populated(store_root)
    connection = sqlite3.connect(str(path))
    try:
        (blob,) = connection.execute("SELECT key_bytes FROM request_map").fetchone()
        key = json.loads(bytes(blob).decode("utf-8"))
        key["model_id"] = "tampered-model"
        connection.execute(
            "UPDATE request_map SET key_bytes = ?",
            (json.dumps(key, sort_keys=True, separators=(",", ":")).encode("utf-8"),),
        )
        connection.commit()
    finally:
        connection.close()
    assert verifier.verify_store(path)["problems"]


def test_verifier_detects_a_planted_orphan_mapping(store_root) -> None:
    path = _populated(store_root)
    connection = sqlite3.connect(str(path))
    try:
        connection.execute("PRAGMA foreign_keys=OFF")
        connection.execute("DELETE FROM cas_entries")
        connection.commit()
    finally:
        connection.close()
    problems = verifier.verify_store(path)["problems"]
    assert any("missing entry" in p for p in problems), problems


def test_verifier_detects_a_planted_response_digest_mismatch(store_root) -> None:
    path = _populated(store_root)
    connection = sqlite3.connect(str(path))
    try:
        (blob, digest) = connection.execute("SELECT entry_bytes, entry_digest FROM cas_entries").fetchone()
        document = json.loads(bytes(blob).decode("utf-8"))
        document["response_digest"] = "0" * 64
        # Recompute the entry digest so ONLY the response digest is wrong.
        import hashlib as _h

        canonical = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        new_digest = _h.sha256(b"zonghe.cache-entry/v1" + b"\x00" + canonical).hexdigest()
        connection.execute("UPDATE cas_entries SET entry_bytes = ?", (canonical,))
        connection.execute(
            "UPDATE cas_entries SET entry_digest = ? WHERE entry_digest = ?", (new_digest, digest)
        )
        connection.execute(
            "UPDATE request_map SET entry_digest = ? WHERE entry_digest = ?", (new_digest, digest)
        )
        connection.commit()
    finally:
        connection.close()
    problems = verifier.verify_store(path)["problems"]
    assert any("response_digest" in p for p in problems), problems


def test_verifier_reports_information_without_alarming(store_root) -> None:
    """A store with entries but no mappings is reported as orphans, not as corruption."""
    path = _populated(store_root)
    connection = sqlite3.connect(str(path))
    try:
        connection.execute("DELETE FROM request_map")
        connection.commit()
    finally:
        connection.close()
    report = verifier.verify_store(path)
    assert report["problems"] == [], "an orphan with no eviction policy is not a fault"
    assert report["orphan_entries"] == 1
