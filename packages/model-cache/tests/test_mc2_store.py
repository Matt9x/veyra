"""MC2 test families 1-7: store format, entry builder, semantic digest, CAS addressing,
request mapping, idempotence, and conflict.

All responses are synthetic fixtures. No provider is called, no credential is read.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3

import pytest

from conftest import NS_MC2_A, NS_MC2_B, make_response, make_store_request, make_tool_call_response

from zonghe_model_cache import (
    STORE_FORMAT_VERSION,
    CacheabilityRefused,
    DurableResponseStore,
    EntryInvalid,
    KeyConflict,
    LookupOutcome,
    StoreFormatIncompatible,
    StoreLocationRefused,
    build_durable_entry,
    canonical_entry_bytes,
    entry_digest,
    key_locator_digest,
    response_digest,
    validate_durable_entry,
)

FROZEN_KEY_FIELDS = {
    "cache_contract_epoch",
    "workspace_namespace",
    "provider_id",
    "model_id",
    "request_digest",
}


# ======================================================================================
# Family 1 -- store format
# ======================================================================================


def test_store_format_version_is_a_physical_revision() -> None:
    """`STORE_FORMAT_VERSION` (physical) is a distinct concept from `CacheContractEpoch` (semantic).

    They coincide at 1 today, which is precisely why the distinction is asserted explicitly rather
    than left to look like one variable.
    """
    from zonghe_model_cache import EPOCH

    assert STORE_FORMAT_VERSION == 1
    assert EPOCH == 1
    assert isinstance(STORE_FORMAT_VERSION, int)


def test_new_store_initializes_and_records_format(store) -> None:
    connection = sqlite3.connect(str(store.path))
    try:
        rows = dict(connection.execute("SELECT key, value FROM store_meta").fetchall())
    finally:
        connection.close()
    assert rows["store_format_version"] == str(STORE_FORMAT_VERSION)
    assert "created_at" in rows


def test_required_tables_and_columns_exist(store) -> None:
    connection = sqlite3.connect(str(store.path))
    try:
        tables = {r[0] for r in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert {"store_meta", "cas_entries", "request_map"} <= tables
        entry_cols = {r[1] for r in connection.execute("PRAGMA table_info(cas_entries)")}
        map_cols = {r[1] for r in connection.execute("PRAGMA table_info(request_map)")}
        assert {"entry_digest", "entry_bytes", "response_digest", "created_at"} <= entry_cols
        assert {
            "key_locator_digest",
            "key_bytes",
            "entry_digest",
            "invalidated",
            "invalidated_reason",
            "created_at",
        } <= map_cols
    finally:
        connection.close()


def test_unsupported_store_format_is_refused(store_root) -> None:
    """MC2-C9: a future store format is refused, never silently migrated or recreated."""
    path = store_root / "cache.sqlite3"
    DurableResponseStore(path)
    connection = sqlite3.connect(str(path))
    try:
        connection.execute("UPDATE store_meta SET value = '99' WHERE key = 'store_format_version'")
        connection.commit()
    finally:
        connection.close()
    with pytest.raises(StoreFormatIncompatible):
        DurableResponseStore(path)


def test_unversioned_populated_store_is_refused(store_root) -> None:
    """A store with content but no recorded format must not be reinterpreted."""
    path = store_root / "cache.sqlite3"
    store = DurableResponseStore(path)
    store.capture(request=make_store_request(), response=make_response())
    connection = sqlite3.connect(str(path))
    try:
        connection.execute("DELETE FROM store_meta WHERE key = 'store_format_version'")
        connection.commit()
    finally:
        connection.close()
    with pytest.raises(StoreFormatIncompatible):
        DurableResponseStore(path)


def test_journal_mode_and_synchronous_were_measured_not_assumed(store) -> None:
    """Assert the settings the store actually adopts.

    `journal_mode` is a property of the DATABASE file, so any connection observes it. `synchronous`
    and `foreign_keys` are properties of a CONNECTION, so they must be read through the store's own
    connection factory -- a bare `sqlite3.connect` would show defaults and prove nothing about the
    store. That distinction is the difference between measuring the store and measuring Python.
    """
    connection = store._connect()
    try:
        journal = connection.execute("PRAGMA journal_mode").fetchone()[0]
        synchronous = connection.execute("PRAGMA synchronous").fetchone()[0]
        foreign_keys = connection.execute("PRAGMA foreign_keys").fetchone()[0]
    finally:
        connection.close()
    assert journal.lower() == "wal", "WAL was measured available on this host"
    assert synchronous == 2, "synchronous=FULL (2) is the conservative setting"
    assert foreign_keys == 1, "foreign_keys must be ON"


def test_foreign_key_integrity_is_enforced(store) -> None:
    """A mapping referencing a nonexistent entry must be rejected by the database itself."""
    connection = sqlite3.connect(str(store.path))
    try:
        connection.execute("PRAGMA foreign_keys=ON")
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                "INSERT INTO request_map(key_locator_digest, key_bytes, entry_digest, invalidated, "
                "created_at) VALUES ('x', 'y', 'missing-entry', 0, '2026-01-01T00:00:00Z')",
            )
    finally:
        connection.close()


# ======================================================================================
# Family 2 -- entry builder
# ======================================================================================


def test_builder_produces_a_schema_valid_entry() -> None:
    entry = build_durable_entry(
        request=make_store_request(), response=make_response(), created_at="2026-01-01T00:00:00Z"
    )
    assert validate_durable_entry(entry) == entry


def test_builder_binds_identity_from_the_request() -> None:
    request = make_store_request(namespace=NS_MC2_B, provider_id="agnes", model_id="agnes-3.0-flash")
    entry = build_durable_entry(request=request, response=make_response(), created_at="2026-01-01T00:00:00Z")
    assert entry["workspace_namespace"] == NS_MC2_B
    assert entry["provider_id"] == "agnes"
    assert entry["model_id"] == "agnes-3.0-flash"
    assert entry["cache_contract_epoch"] == 1


def test_builder_records_unknown_usage_by_default() -> None:
    """R1-D: a provider that reported nothing stores five literal "unknown" values, never zeros."""
    entry = build_durable_entry(
        request=make_store_request(), response=make_response(), created_at="2026-01-01T00:00:00Z"
    )
    usage = entry["origin_provider_usage"]
    assert len(usage) == 5
    assert set(usage.values()) == {"unknown"}
    for value in usage.values():
        assert value != 0, "zero must never be manufactured for absent provider data"


def test_builder_marks_entry_cacheable_and_terminal() -> None:
    entry = build_durable_entry(
        request=make_store_request(), response=make_response(), created_at="2026-01-01T00:00:00Z"
    )
    assert entry["cacheability_disposition"] == "CACHEABLE"
    assert entry["terminal"] is True


def test_builder_refuses_malformed_response() -> None:
    with pytest.raises(EntryInvalid):
        build_durable_entry(
            request=make_store_request(),
            response={"cache_contract_epoch": 1, "kind": "PROPOSE_FINISH"},
            created_at="2026-01-01T00:00:00Z",
        )


def test_builder_refuses_cross_kind_garbage_fields() -> None:
    """PROPOSE_FINISH carrying TOOL_CALL fields is a schema RED, not a tolerated extra."""
    response = make_response()
    response["action"] = "read_file"
    with pytest.raises(EntryInvalid):
        build_durable_entry(
            request=make_store_request(), response=response, created_at="2026-01-01T00:00:00Z"
        )


def test_builder_never_trusts_a_caller_supplied_request_digest() -> None:
    """MC2 section P: a supplied digest can only cause a refusal, never substitute for recomputation."""
    from zonghe_model_cache import derive_identity
    from zonghe_model_cache.store_errors import EntryDigestMismatch

    truth = derive_identity(make_store_request()).request_digest
    wrong = ("0" if truth[0] != "0" else "1") + truth[1:]
    with pytest.raises(EntryDigestMismatch):
        build_durable_entry(
            request=make_store_request(),
            response=make_response(),
            created_at="2026-01-01T00:00:00Z",
            expected_request_digest=wrong,
        )
    entry = build_durable_entry(
        request=make_store_request(),
        response=make_response(),
        created_at="2026-01-01T00:00:00Z",
        expected_request_digest=truth,
    )
    assert entry["request_digest"] == truth


def test_builder_never_trusts_a_caller_supplied_response_digest() -> None:
    from zonghe_model_cache.store_errors import EntryDigestMismatch

    truth = response_digest(make_response())
    wrong = ("0" if truth[0] != "0" else "1") + truth[1:]
    with pytest.raises(EntryDigestMismatch):
        build_durable_entry(
            request=make_store_request(),
            response=make_response(),
            created_at="2026-01-01T00:00:00Z",
            expected_response_digest=wrong,
        )


# ======================================================================================
# Family 3 -- response semantic digest, both directions (MC2 section AH)
# ======================================================================================


def test_response_digest_moves_when_kind_changes() -> None:
    assert response_digest(make_response(kind="PROPOSE_FINISH")) != response_digest(
        make_response(kind="REQUEST_INPUT")
    )


def test_response_digest_moves_when_rationale_byte_changes() -> None:
    assert response_digest(make_response(rationale="done")) != response_digest(
        make_response(rationale="done.")
    )


def test_response_digest_ignores_usage_but_entry_digest_does_not() -> None:
    """Usage is accounting, deliberately outside the semantic digest (MC0 P/V split)."""
    base = build_durable_entry(
        request=make_store_request(), response=make_response(), created_at="2026-01-01T00:00:00Z"
    )
    with_usage = build_durable_entry(
        request=make_store_request(),
        response=make_response(),
        created_at="2026-01-01T00:00:00Z",
        origin_provider_usage={
            "provider_uncached_input_tokens": 10,
            "provider_cache_read_tokens": 0,
            "provider_cache_write_tokens": 0,
            "provider_output_tokens": 5,
            "provider_reasoning_tokens": "unknown",
        },
    )
    assert base["response_digest"] == with_usage["response_digest"]
    assert entry_digest(base) != entry_digest(with_usage)


def test_response_digest_ignores_provenance_but_entry_digest_does_not() -> None:
    base = build_durable_entry(
        request=make_store_request(), response=make_response(), created_at="2026-01-01T00:00:00Z"
    )
    with_id = build_durable_entry(
        request=make_store_request(),
        response=make_response(),
        created_at="2026-01-01T00:00:00Z",
        origin_provider_request_id="req-synthetic-0001",
        runtime_head_at_capture="9b69e8d312e1dc48a971b031f011ceabfe5edc21",
    )
    assert base["response_digest"] == with_id["response_digest"]
    assert entry_digest(base) != entry_digest(with_id)


def test_response_digest_matches_an_independent_recomputation() -> None:
    """Recompute the frozen recipe here from the contract text, without the production helper."""
    response = make_response(kind="REQUEST_INPUT", rationale="which file?")
    payload = json.dumps(
        {"kind": response["kind"], "rationale": response["rationale"]},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    expected = hashlib.sha256(b"zonghe.model-response/v1" + b"\x00" + payload).hexdigest()
    assert response_digest(response) == expected


# ======================================================================================
# Family 4 -- CAS content addressing (MC2 section AG)
# ======================================================================================


def test_same_entry_bytes_give_the_same_digest() -> None:
    a = build_durable_entry(
        request=make_store_request(), response=make_response(), created_at="2026-01-01T00:00:00Z"
    )
    b = build_durable_entry(
        request=make_store_request(), response=make_response(), created_at="2026-01-01T00:00:00Z"
    )
    assert canonical_entry_bytes(a) == canonical_entry_bytes(b)
    assert entry_digest(a) == entry_digest(b)


def test_one_semantic_byte_changes_the_entry_digest() -> None:
    a = build_durable_entry(
        request=make_store_request(), response=make_response(rationale="alpha"),
        created_at="2026-01-01T00:00:00Z",
    )
    b = build_durable_entry(
        request=make_store_request(), response=make_response(rationale="alphb"),
        created_at="2026-01-01T00:00:00Z",
    )
    assert entry_digest(a) != entry_digest(b)


def test_one_metadata_byte_changes_only_the_storage_digest() -> None:
    a = build_durable_entry(
        request=make_store_request(), response=make_response(), created_at="2026-01-01T00:00:00Z"
    )
    b = build_durable_entry(
        request=make_store_request(), response=make_response(), created_at="2026-01-01T00:00:01Z"
    )
    assert a["response_digest"] == b["response_digest"], "created_at is not semantic"
    assert entry_digest(a) != entry_digest(b), "created_at is part of the stored entry"


def test_object_key_insertion_order_does_not_change_entry_bytes() -> None:
    """Canonical serialization, not Python repr. Insertion order must be irrelevant."""
    entry = build_durable_entry(
        request=make_store_request(), response=make_response(), created_at="2026-01-01T00:00:00Z"
    )
    shuffled = dict(reversed(list(entry.items())))
    assert canonical_entry_bytes(entry) == canonical_entry_bytes(shuffled)
    assert entry_digest(entry) == entry_digest(shuffled)


def test_entry_digest_domain_prefix_is_load_bearing() -> None:
    """MC2 mutation M7: dropping the domain prefix must change the digest."""
    entry = build_durable_entry(
        request=make_store_request(), response=make_response(), created_at="2026-01-01T00:00:00Z"
    )
    payload = canonical_entry_bytes(entry)
    with_domain = hashlib.sha256(b"zonghe.cache-entry/v1" + b"\x00" + payload).hexdigest()
    without_domain = hashlib.sha256(payload).hexdigest()
    assert entry_digest(entry) == with_domain
    assert entry_digest(entry) != without_domain


def test_cas_entry_is_immutable_across_recapture(store) -> None:
    entry = build_durable_entry(
        request=make_store_request(), response=make_response(), created_at="2026-01-01T00:00:00Z"
    )
    store.capture(request=make_store_request(), response=make_response(), entry=entry)
    connection = sqlite3.connect(str(store.path))
    try:
        before = connection.execute("SELECT entry_bytes FROM cas_entries").fetchall()
    finally:
        connection.close()
    store.capture(request=make_store_request(), response=make_response(), entry=entry)
    connection = sqlite3.connect(str(store.path))
    try:
        after = connection.execute("SELECT entry_bytes FROM cas_entries").fetchall()
    finally:
        connection.close()
    assert before == after


# ======================================================================================
# Family 5 -- request mapping (MC2 sections K/M/N/AJ)
# ======================================================================================


def test_exact_request_maps_to_exactly_one_entry(store) -> None:
    store.capture(request=make_store_request(), response=make_response())
    counts = store.characterize()
    assert counts["cas_entries"] == 1
    assert counts["request_mappings"] == 1


def test_same_key_different_entry_is_conflict_not_corruption(store) -> None:
    """MC2 sections N/AJ: two provider calls may legitimately differ."""
    store.capture(request=make_store_request(), response=make_response(rationale="first"))
    with pytest.raises(KeyConflict):
        store.capture(request=make_store_request(), response=make_response(rationale="second"))
    result = store.lookup(make_store_request())
    assert result.outcome == LookupOutcome.HIT
    assert result.entry["semantic"]["rationale"] == "first"


def test_conflict_leaves_no_second_mapping(store) -> None:
    store.capture(request=make_store_request(), response=make_response(rationale="first"))
    with pytest.raises(KeyConflict):
        store.capture(request=make_store_request(), response=make_response(rationale="second"))
    assert store.characterize()["request_mappings"] == 1


def test_different_requests_get_independent_mappings(store) -> None:
    store.capture(request=make_store_request(user="one"), response=make_response(rationale="r1"))
    store.capture(request=make_store_request(user="two"), response=make_response(rationale="r2"))
    assert store.lookup(make_store_request(user="one")).entry["semantic"]["rationale"] == "r1"
    assert store.lookup(make_store_request(user="two")).entry["semantic"]["rationale"] == "r2"


def test_no_raw_message_content_in_index_tables(store) -> None:
    """MC2 sections K/AN: the mapping stores key material only, never prompt bodies."""
    secret = 'ARCHIVE-FIXTURE-SYNTHETIC-CONTENT'
    store.capture(request=make_store_request(user=secret), response=make_response())
    connection = sqlite3.connect(str(store.path))
    try:
        rows = connection.execute("SELECT key_bytes FROM request_map").fetchall()
    finally:
        connection.close()
    for (payload,) in rows:
        assert secret.encode("utf-8") not in bytes(payload)
        assert b"messages" not in bytes(payload)


def test_key_bytes_carry_exactly_the_frozen_five_fields(store) -> None:
    store.capture(request=make_store_request(), response=make_response())
    connection = sqlite3.connect(str(store.path))
    try:
        (payload,) = connection.execute("SELECT key_bytes FROM request_map").fetchone()
    finally:
        connection.close()
    assert set(json.loads(bytes(payload).decode("utf-8"))) == FROZEN_KEY_FIELDS


# ======================================================================================
# Family 6 -- idempotence
# ======================================================================================


def test_same_entry_recapture_is_idempotent(store) -> None:
    entry = build_durable_entry(
        request=make_store_request(), response=make_response(), created_at="2026-01-01T00:00:00Z"
    )
    first = store.capture(request=make_store_request(), response=make_response(), entry=entry)
    second = store.capture(request=make_store_request(), response=make_response(), entry=entry)
    assert first.status == "STORED"
    assert second.status == "IDEMPOTENT_SAME"
    assert first.entry_digest == second.entry_digest
    assert first.key_locator_digest == second.key_locator_digest


def test_idempotent_recapture_grows_nothing(store) -> None:
    entry = build_durable_entry(
        request=make_store_request(), response=make_response(), created_at="2026-01-01T00:00:00Z"
    )
    for _ in range(5):
        store.capture(request=make_store_request(), response=make_response(), entry=entry)
    counts = store.characterize()
    assert counts["cas_entries"] == 1
    assert counts["request_mappings"] == 1


# ======================================================================================
# Family 7 -- lookup vocabulary (MC2 sections T/U/V)
# ======================================================================================


def test_lookup_missing_request_is_miss(store) -> None:
    assert store.lookup(make_store_request()).outcome == LookupOutcome.MISS


def test_lookup_after_capture_is_hit(store) -> None:
    store.capture(request=make_store_request(), response=make_response())
    result = store.lookup(make_store_request())
    assert result.outcome == LookupOutcome.HIT
    assert result.is_hit
    assert result.entry["semantic"]["kind"] == "PROPOSE_FINISH"


def test_lookup_exposes_no_provider_interface(store) -> None:
    """A HIT is a local storage fact; MC2 has no provider surface at all."""
    store.capture(request=make_store_request(), response=make_response())
    assert store.lookup(make_store_request()).is_hit
    assert not hasattr(store, "provider")
    assert not hasattr(store, "adapter")


def test_lookup_refuses_tool_call_entries(store) -> None:
    """MC2 section AL: a well-formed TOOL_CALL is refused at the store boundary."""
    with pytest.raises(CacheabilityRefused):
        store.capture(request=make_store_request(), response=make_tool_call_response())
    counts = store.characterize()
    assert counts["cas_entries"] == 0, "no CAS payload may be written"
    assert counts["request_mappings"] == 0, "no mapping may be written"
    assert store.lookup(make_store_request()).outcome == LookupOutcome.MISS


def test_store_location_inside_forbidden_root_is_refused(tmp_path) -> None:
    """MC2 section AT: the cache database must not live inside the workspace under test."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    with pytest.raises(StoreLocationRefused):
        DurableResponseStore(workspace / "cache.sqlite3", forbidden_roots=(workspace,))


def test_store_location_outside_forbidden_root_is_allowed(tmp_path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    root = tmp_path / "store-root"
    root.mkdir()
    opened = DurableResponseStore(root / "cache.sqlite3", forbidden_roots=(workspace,))
    assert opened.path.exists()
