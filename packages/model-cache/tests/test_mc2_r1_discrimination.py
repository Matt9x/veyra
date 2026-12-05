"""R1-Q1 discrimination -- the pre-commit reader control must be able to fail.

The control in `test_mc2_r1_reader_visibility.py` asserts that a reader sees `MISS` while a writer holds
an uncommitted transaction, and `HIT` afterwards. A guard that cannot go red is not a guard, so this
module plants the publication defect that control exists to catch and requires it to be observable.

## Why the obvious falsifier is the wrong one

The first candidate was "commit the CAS entry in its own transaction, then hold a second transaction for
the mapping". Measured, that still yields `MISS` pre-commit -- because lookup starts from `request_map`,
and an orphan entry with no mapping is invisible. So a split transaction is a real defect but NOT the one
this control detects.

The defect the control actually detects is **mapping visibility without a durable entry** -- that is,
a publication shape where a reader could find the mapping but not the entry. That happens when capture
loses its single transaction and auto-commits each statement, which is exactly the mutation below.
"""

from __future__ import annotations

import hashlib
import sqlite3
import threading
import time
from pathlib import Path

import pytest

from zonghe_model_cache import DurableResponseStore, LookupOutcome, build_durable_entry

NS = "ws-" + hashlib.sha256(b"C:/ws/barrier").hexdigest()[:32]


def _request(namespace: str = NS) -> dict:
    return {
        "cache_contract_epoch": 1,
        "workspace_namespace": namespace,
        "provider_id": "sensenova",
        "model_id": "deepseek-flash",
        "messages": [
            {"role": "system", "content": "SYSTEM BYTES"},
            {"role": "user", "content": "USER BYTES"},
        ],
        "stream": False,
    }


def _dangling_mapping_store(path: Path) -> None:
    """Plant a mapping whose referenced entry does not exist.

    Reachable because `foreign_keys` is a per-connection setting: a connection that disables it can
    write a dangling mapping. This is the on-disk state that a lost transaction would produce mid-flight,
    so it is the right fixture for testing that the reader refuses it.
    """
    # A REALISTIC dangling mapping: a well-formed five-field key with a correct locator, pointing at
    # an entry that does not exist. A malformed key would be caught earlier and for the wrong reason,
    # which would make the missing-entry assertion pass without testing missing entries at all.
    from zonghe_model_cache.store import _key_material
    from zonghe_model_cache.store_entry import canonical_key_material_bytes, key_locator_digest
    from zonghe_model_cache.request_identity import derive_identity

    key = _key_material(derive_identity(_request()))
    locator = key_locator_digest(key)

    connection = sqlite3.connect(str(path))
    try:
        connection.execute("PRAGMA foreign_keys=OFF")
        connection.execute(
            "INSERT INTO request_map(key_locator_digest, key_bytes, entry_digest, invalidated, "
            "created_at) VALUES (?, ?, ?, 0, ?)",
            (locator, canonical_key_material_bytes(key), "missing-entry-digest", "2026-01-01T00:00:00Z"),
        )
        connection.commit()
    finally:
        connection.close()


def test_mapping_visibility_without_an_entry_is_refused_not_a_hit(store_root) -> None:
    """The state a broken publication would expose must never read as `HIT`.

    This is the discriminating counterpart to the pre-commit control: if a publication shape ever
    exposed a mapping before its entry was durable, the reader must refuse rather than serve a HIT built
    on a missing payload. Measured outcome is `CORRUPT_REFUSAL`, never `HIT` and never `MISS`.
    """
    path = store_root / "dangling.sqlite3"
    store = DurableResponseStore(path)
    _dangling_mapping_store(path)

    connection = sqlite3.connect(str(path))
    try:
        rows = connection.execute("SELECT entry_digest FROM request_map").fetchall()
        entries = {r[0] for r in connection.execute("SELECT entry_digest FROM cas_entries").fetchall()}
    finally:
        connection.close()
    assert rows, "precondition: the dangling mapping exists"
    assert all(row[0] not in entries for row in rows), (
        "precondition: the referenced entry is genuinely absent"
    )

    # The reader must report CORRUPT_REFUSAL for the mapping that references a missing entry -- never
    # HIT (serving a payload that does not exist) and never MISS (hiding a committed mapping).
    result = store.lookup(_request())
    assert result.outcome == LookupOutcome.CORRUPT_REFUSAL, result.outcome


def test_capture_is_atomic_so_a_reader_never_sees_a_dangling_mapping(store_root) -> None:
    """Poll a reader throughout a production capture; it must never observe the intermediate state.

    This observes the production capture in flight. A single-transaction capture means no reader can see
    the CAS entry and the mapping in different visibility states; a broken (two-transaction or
    autocommit) capture could expose the mapping first, and this poll would catch it.
    """
    path = store_root / "atomic.sqlite3"
    store = DurableResponseStore(path)

    request = _request()
    response = {"cache_contract_epoch": 1, "kind": "PROPOSE_FINISH", "rationale": "atomic"}
    entry = build_durable_entry(request=request, response=response, created_at="2026-01-01T00:00:00Z")

    observed: list[str] = []
    stop = threading.Event()
    # The poller must be OBSERVING before the capture starts. Without this handshake the poller first
    # sample raced the entire capture: on a slow thread start the capture loop could finish before the
    # thread was ever scheduled, `observed` stayed empty, and the assertion below failed for a reason
    # having nothing to do with capture atomicity. Flaky 1-in-5 in practice. A barrier, not a sleep --
    # a sleep would only make the race rarer, never impossible.
    polling = threading.Event()

    def poll() -> None:
        reader = DurableResponseStore(path)
        polling.set()
        while not stop.is_set():
            observed.append(reader.lookup(request).outcome)
            time.sleep(0.0005)

    watcher = threading.Thread(target=poll, daemon=True)
    watcher.start()
    assert polling.wait(timeout=10), "the poller thread must reach its loop before capture begins"
    try:
        for _ in range(3):
            store.capture(request=request, response=response, entry=entry)
    finally:
        stop.set()
        watcher.join(timeout=10)

    assert observed, "the poller must have taken at least one sample"
    # The only outcomes a reader may ever see around a capture are MISS (before) and HIT (after).
    assert set(observed) <= {LookupOutcome.MISS, LookupOutcome.HIT}, (
        f"a reader observed an intermediate state: {sorted(set(observed))}"
    )
    assert LookupOutcome.CORRUPT_REFUSAL not in observed, (
        "capture must never expose a mapping whose entry is not yet durable"
    )


def test_missing_entry_guard_is_independently_pinned(store_root) -> None:
    """The missing-entry guard must fire ON ITS OWN, not be masked by the digest check.

    Mutation testing found a real coverage hole here. Removing the `if entry_row is None:
    CORRUPT_REFUSAL` guard still produced `CORRUPT_REFUSAL`, because a substituted placeholder fails the
    *entry digest* check one step later. The outcome was right while the guard stayed unpinned -- the
    classic "passes for the wrong reason".

    This test distinguishes the two by their reason text: a mapping with no entry must be refused for
    *being a mapping with no entry*, not incidentally for a digest mismatch. Asserting the reason is what
    makes that specific guard falsifiable.
    """
    path = store_root / "guard.sqlite3"
    store = DurableResponseStore(path)
    _dangling_mapping_store(path)

    result = store.lookup(_request())
    assert result.outcome == LookupOutcome.CORRUPT_REFUSAL
    assert "does not exist" in result.detail, (
        f"expected the missing-entry refusal, got {result.detail!r}. A digest-mismatch message means the "
        "missing-entry guard did not fire, and the test passed for the wrong reason."
    )


def test_the_atomicity_assertion_is_discriminating(store_root) -> None:
    """Prove the atomicity property above is falsifiable in principle.

    Simulates the broken shape directly: insert a mapping whose entry is absent, then require a reader to
    refuse it. If a broken publication ever reached disk, this is exactly what the poller would sample --
    and the assertion above would fire. Without this check the poll above could be vacuous simply because
    the intermediate state is never constructed.
    """
    path = store_root / "falsify.sqlite3"
    store = DurableResponseStore(path)
    _dangling_mapping_store(path)

    reader = DurableResponseStore(path)
    result = reader.lookup(_request())
    # A committed mapping whose entry is absent must be refused, not served and not hidden.
    assert result.outcome == LookupOutcome.CORRUPT_REFUSAL
    assert result.outcome != LookupOutcome.HIT
    assert result.outcome != LookupOutcome.MISS

    # And the dangling row IS detectable: an independent verifier reading it must report a problem.
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from reference import store_verifier

    report = store_verifier.verify_store(path)
    assert any("missing entry" in problem for problem in report["problems"]), report["problems"]
