"""MC2 test families 8-14: invalidation, corruption plants, workspace isolation, and privacy.

Every corruption is planted in a **disposable** store database created by the test. The production
store is never damaged, and no test writes to a shared database.
"""

from __future__ import annotations

import json
import sqlite3

import pytest

from conftest import NS_MC2_A, NS_MC2_B, make_response, make_store_request

from zonghe_model_cache import (
    DurableResponseStore,
    LookupOutcome,
    StoreCorruption,
    build_durable_entry,
    canonical_entry_bytes,
    entry_digest,
    key_locator_digest,
    response_digest,
)
from zonghe_model_cache.store import _key_material
from zonghe_model_cache.request_identity import derive_identity


def _capture_one(store, *, request=None, response=None, created_at="2026-01-01T00:00:00Z"):
    """Capture a single entry and return (request, entry, entry_digest_value)."""
    request = request if request is not None else make_store_request()
    response = response if response is not None else make_response()
    entry = build_durable_entry(request=request, response=response, created_at=created_at)
    store.capture(request=request, response=response, entry=entry)
    return request, entry, entry_digest(entry)


def _raw(path) -> sqlite3.Connection:
    """A raw connection for planting corruption. Foreign keys OFF so plants are possible."""
    connection = sqlite3.connect(str(path))
    connection.execute("PRAGMA foreign_keys=OFF")
    return connection


# ======================================================================================
# Family 8 -- manual invalidation (MC2 sections S/AP)
# ======================================================================================


def test_invalidation_turns_hit_into_stale_bypass(store) -> None:
    request, _, _ = _capture_one(store)
    assert store.lookup(request).outcome == LookupOutcome.HIT
    assert store.invalidate(request, reason="operator retired this entry") is True
    assert store.lookup(request).outcome == LookupOutcome.STALE_BYPASS


def test_invalidation_never_rewrites_cas_bytes(store) -> None:
    """MC2 section S: the immutable entry stays byte-identical; only metadata changes."""
    request, entry, digest = _capture_one(store)
    connection = sqlite3.connect(str(store.path))
    try:
        before = bytes(connection.execute("SELECT entry_bytes FROM cas_entries").fetchone()[0])
    finally:
        connection.close()
    store.invalidate(request, reason="manual")
    connection = sqlite3.connect(str(store.path))
    try:
        after = bytes(connection.execute("SELECT entry_bytes FROM cas_entries").fetchone()[0])
    finally:
        connection.close()
    assert before == after
    assert entry_digest(json.loads(after.decode("utf-8"))) == digest
    assert response_digest(entry["semantic"]) == entry["response_digest"]


def test_stale_bypass_is_not_miss(store) -> None:
    """MC2 section S: an invalidated mapping reports STALE_BYPASS, never MISS."""
    request, _, _ = _capture_one(store)
    store.invalidate(request, reason="manual")
    outcome = store.lookup(request).outcome
    assert outcome == LookupOutcome.STALE_BYPASS
    assert outcome != LookupOutcome.MISS


def test_invalidation_is_sticky_across_recapture(store) -> None:
    """MC2 section AP: an ordinary recapture must NOT silently resurrect invalidated data."""
    request, entry, _ = _capture_one(store)
    store.invalidate(request, reason="manual")
    store.capture(request=request, response=make_response(), entry=entry)
    assert store.lookup(request).outcome == LookupOutcome.STALE_BYPASS


def test_invalidation_of_unknown_request_reports_false(store) -> None:
    assert store.invalidate(make_store_request(user="never-stored"), reason="x") is False


def test_invalidation_reason_is_stored_as_bounded_local_text(store) -> None:
    request, _, _ = _capture_one(store)
    store.invalidate(request, reason="operator note")
    connection = sqlite3.connect(str(store.path))
    try:
        reason = connection.execute("SELECT invalidated_reason FROM request_map").fetchone()[0]
    finally:
        connection.close()
    assert reason == "operator note"


def test_invalidation_reason_length_is_bounded(store) -> None:
    from zonghe_model_cache import StoreUnavailable

    request, _, _ = _capture_one(store)
    with pytest.raises(StoreUnavailable):
        store.invalidate(request, reason="x" * 513)


# ======================================================================================
# Family 9 -- corruption plants (MC2 section AF)
# ======================================================================================


def test_mc2_c1_entry_blob_byte_mutation(store) -> None:
    request, _, _ = _capture_one(store)
    connection = _raw(store.path)
    try:
        payload = bytearray(connection.execute("SELECT entry_bytes FROM cas_entries").fetchone()[0])
        payload[len(payload) // 2] = payload[len(payload) // 2] ^ 0x01
        connection.execute("UPDATE cas_entries SET entry_bytes = ?", (bytes(payload),))
        connection.commit()
    finally:
        connection.close()
    assert store.lookup(request).outcome == LookupOutcome.CORRUPT_REFUSAL


def test_mc2_c2_wrong_entry_digest(store) -> None:
    request, _, digest = _capture_one(store)
    wrong = ("0" if digest[0] != "0" else "1") + digest[1:]
    connection = _raw(store.path)
    try:
        connection.execute("UPDATE request_map SET entry_digest = ?", (wrong,))
        connection.commit()
    finally:
        connection.close()
    assert store.lookup(request).outcome == LookupOutcome.CORRUPT_REFUSAL


def test_mc2_c3_wrong_response_digest(store) -> None:
    request, entry, digest = _capture_one(store)
    tampered = dict(entry)
    tampered["response_digest"] = ("0" if entry["response_digest"][0] != "0" else "1") + entry["response_digest"][1:]
    tampered_bytes = canonical_entry_bytes(tampered)
    new_digest = entry_digest(tampered)
    connection = _raw(store.path)
    try:
        connection.execute("DELETE FROM cas_entries")
        connection.execute(
            "INSERT INTO cas_entries(entry_digest, entry_bytes, response_digest, created_at) VALUES (?,?,?,?)",
            (new_digest, tampered_bytes, tampered["response_digest"], tampered["created_at"]),
        )
        connection.execute("UPDATE request_map SET entry_digest = ?", (new_digest,))
        connection.commit()
    finally:
        connection.close()
    assert store.lookup(request).outcome == LookupOutcome.CORRUPT_REFUSAL


def test_mc2_c4_mapping_references_missing_entry(store) -> None:
    request, _, _ = _capture_one(store)
    connection = _raw(store.path)
    try:
        connection.execute("DELETE FROM cas_entries")
        connection.commit()
    finally:
        connection.close()
    outcome = store.lookup(request).outcome
    assert outcome == LookupOutcome.CORRUPT_REFUSAL
    assert outcome != LookupOutcome.MISS, "a missing entry is corruption, not an empty cache"


def test_mc2_c5_mapping_key_bytes_differ_from_locator(store) -> None:
    request, _, _ = _capture_one(store)
    key = _key_material(derive_identity(request))
    tampered = dict(key)
    tampered["model_id"] = "a-different-model"
    connection = _raw(store.path)
    try:
        connection.execute(
            "UPDATE request_map SET key_bytes = ?",
            (json.dumps(tampered, sort_keys=True, separators=(",", ":")).encode("utf-8"),),
        )
        connection.commit()
    finally:
        connection.close()
    assert store.lookup(request).outcome == LookupOutcome.CORRUPT_REFUSAL


def test_mc2_c6_entry_identity_fields_disagree_with_key(store) -> None:
    """The stored entry claims a different provider than the key that references it."""
    request, entry, _ = _capture_one(store)
    tampered = dict(entry)
    tampered["provider_id"] = "someone-else"
    new_bytes = canonical_entry_bytes(tampered)
    new_digest = entry_digest(tampered)
    connection = _raw(store.path)
    try:
        connection.execute("DELETE FROM cas_entries")
        connection.execute(
            "INSERT INTO cas_entries(entry_digest, entry_bytes, response_digest, created_at) VALUES (?,?,?,?)",
            (new_digest, new_bytes, tampered["response_digest"], tampered["created_at"]),
        )
        connection.execute("UPDATE request_map SET entry_digest = ?", (new_digest,))
        connection.commit()
    finally:
        connection.close()
    assert store.lookup(request).outcome == LookupOutcome.CORRUPT_REFUSAL


def test_mc2_c7_schema_invalid_entry_json(store) -> None:
    request, entry, _ = _capture_one(store)
    broken = {"cache_contract_epoch": 1, "semantic": {"kind": "PROPOSE_FINISH"}}
    broken_bytes = canonical_entry_bytes(broken)
    broken_digest = entry_digest(broken)
    connection = _raw(store.path)
    try:
        connection.execute("DELETE FROM cas_entries")
        connection.execute(
            "INSERT INTO cas_entries(entry_digest, entry_bytes, response_digest, created_at) VALUES (?,?,?,?)",
            (broken_digest, broken_bytes, "0" * 64, "2026-01-01T00:00:00Z"),
        )
        connection.execute("UPDATE request_map SET entry_digest = ?", (broken_digest,))
        connection.commit()
    finally:
        connection.close()
    assert store.lookup(request).outcome == LookupOutcome.CORRUPT_REFUSAL


def test_mc2_c8_invalidated_mapping_reports_stale_bypass(store) -> None:
    request, _, _ = _capture_one(store)
    connection = _raw(store.path)
    try:
        connection.execute("UPDATE request_map SET invalidated = 1, invalidated_reason = 'planted'")
        connection.commit()
    finally:
        connection.close()
    assert store.lookup(request).outcome == LookupOutcome.STALE_BYPASS


def test_mc2_c9_unsupported_store_format(store_root) -> None:
    from zonghe_model_cache import StoreFormatIncompatible

    path = store_root / "c9.sqlite3"
    DurableResponseStore(path)
    connection = sqlite3.connect(str(path))
    try:
        connection.execute("UPDATE store_meta SET value = '7' WHERE key = 'store_format_version'")
        connection.commit()
    finally:
        connection.close()
    with pytest.raises(StoreFormatIncompatible):
        DurableResponseStore(path)


def test_mc2_c10_malformed_sqlite_file(store_root) -> None:
    """MC2 section AB: a corrupt database must not be interpreted as an empty cache."""
    path = store_root / "c10.sqlite3"
    path.write_bytes(b"NOT A SQLITE DATABASE" * 64)
    with pytest.raises(StoreCorruption):
        DurableResponseStore(path)


def test_corruption_never_reports_miss(store) -> None:
    """MC2 section V: corruption must never be collapsed into MISS."""
    request, _, _ = _capture_one(store)
    connection = _raw(store.path)
    try:
        connection.execute("DELETE FROM cas_entries")
        connection.commit()
    finally:
        connection.close()
    outcome = store.lookup(request).outcome
    assert outcome == LookupOutcome.CORRUPT_REFUSAL
    assert outcome != LookupOutcome.MISS


# ======================================================================================
# Family 13 -- workspace isolation (MC2 sections AK)
# ======================================================================================


def test_cross_workspace_lookup_is_miss(store) -> None:
    """Store under namespace A; look up under B. Distinct namespaces must not share entries."""
    store.capture(request=make_store_request(namespace=NS_MC2_A), response=make_response(rationale="A"))
    result = store.lookup(make_store_request(namespace=NS_MC2_B))
    assert result.outcome == LookupOutcome.MISS


def test_no_cross_namespace_alternate_index_returned(store) -> None:
    """Inspect the DB directly: no row may offer A's entry to B's key."""
    store.capture(request=make_store_request(namespace=NS_MC2_A), response=make_response(rationale="A"))
    key_b = _key_material(derive_identity(make_store_request(namespace=NS_MC2_B)))
    connection = sqlite3.connect(str(store.path))
    try:
        row = connection.execute(
            "SELECT entry_digest FROM request_map WHERE key_locator_digest = ?",
            (key_locator_digest(key_b),),
        ).fetchone()
    finally:
        connection.close()
    assert row is None


def test_nfc_nfd_workspace_regression_stays_isolated(store, tmp_path) -> None:
    """**The decisive R2 regression fixture, at the STORE layer.**

    Two directories distinct only by Unicode composition are two distinct workspaces, so an entry
    stored under one must be a MISS under the other. This ties the MC2 store to the MC1-R1 repair:
    if the namespace ever collapsed again, these would share an entry.
    """
    from zonghe_model_cache import workspace_namespace

    nfc = tmp_path / "caf\u00e9"
    nfd = tmp_path / "cafe\u0301"
    nfc.mkdir()
    nfd.mkdir()
    ns_nfc = workspace_namespace(nfc)
    ns_nfd = workspace_namespace(nfd)
    assert ns_nfc != ns_nfd, "precondition: R2 keeps these distinct"

    store.capture(
        request=make_store_request(namespace=ns_nfc), response=make_response(rationale="nfc")
    )
    assert store.lookup(make_store_request(namespace=ns_nfc)).outcome == LookupOutcome.HIT
    assert store.lookup(make_store_request(namespace=ns_nfd)).outcome == LookupOutcome.MISS


def test_provider_and_model_are_key_relevant_in_the_store(store) -> None:
    store.capture(request=make_store_request(provider_id="sensenova"), response=make_response(rationale="p1"))
    assert store.lookup(make_store_request(provider_id="agnes")).outcome == LookupOutcome.MISS
    assert store.lookup(make_store_request(model_id="other-model")).outcome == LookupOutcome.MISS


# ======================================================================================
# Family 15 -- privacy (MC2 section AN)
# ======================================================================================


def test_uuid_like_secret_in_response_usage_is_not_in_index_tables(store) -> None:
    """Index tables must never carry prompt bodies. The response text lives only in the CAS blob."""
    secret = "SECRET-RESPONSE-TEXT-0042"
    request = make_store_request()
    store.capture(request=request, response=make_response(rationale=secret))
    connection = sqlite3.connect(str(store.path))
    try:
        key_blobs = [bytes(r[0]) for r in connection.execute("SELECT key_bytes FROM request_map")]
    finally:
        connection.close()
    for blob in key_blobs:
        assert secret.encode("utf-8") not in blob


def test_store_path_is_reported_but_no_health_leak(store) -> None:
    counts = store.characterize()
    assert set(counts) == {
        "path",
        "store_format_version",
        "cas_entries",
        "request_mappings",
        "invalidated_mappings",
        "orphan_entries",
        "broken_mappings",
        "bytes",
    }


def test_no_export_share_or_sync_api_exists() -> None:
    """MC2 section AO: no export, sharing, synchronization, promotion, or backup surface."""
    forbidden = {
        "export",
        "export_all",
        "share",
        "sync",
        "upload",
        "promote",
        "backup",
        "restore_from",
    }
    public = {name for name in dir(DurableResponseStore) if not name.startswith("_")}
    assert not (public & forbidden), f"unauthorized API present: {sorted(public & forbidden)}"
