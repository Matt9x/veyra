"""OV03 journal unit controls: synthetic files, never real task-delivery proof."""
import hashlib
import json

import pytest

from zonghe_runtime.runtime.native_edit_journal import NativeEditJournal, NativeEditJournalRefused
from zonghe_runtime.runtime.native_paths import NativePathPolicy


def make_journal(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    policy = lambda: NativePathPolicy(workspace, read_scopes=(".",), write_scopes=(".",))
    store = NativeEditJournal(tmp_path / "private" / "journal.json", policy=policy,
                              task_id="task", run_id="run")
    return store, workspace, policy


def edit(store, workspace, path, body, invocation):
    store.capture_before(workspace, [path], "apply_patch", invocation_id=invocation)
    target = workspace / path
    if body is None:
        target.unlink()
    else:
        target.write_bytes(body)
    store.mark_applied(workspace, [path], invocation_id=invocation)


def first(store):
    return store.delivery_view()["items"][0]


def test_bound_create_reports_identity_hash_and_no_raw_bytes(tmp_path):
    store, workspace, _ = make_journal(tmp_path)
    body = b"print('OV03 synthetic unit fixture')\n"
    edit(store, workspace, "hello.py", body, "inv-create")
    view = store.delivery_view()
    row = view["items"][0]
    assert view["available"] and view["taskId"] == "task" and view["runId"] == "run"
    assert view["workspace"] == str(workspace) and len(view["journalSource"]) == 64
    assert row["beforeExists"] is False and row["afterExists"] is True
    assert row["confirmed"] and row["lineageComplete"]
    assert row["invocationIds"] == ["inv-create"] and row["pendingInvocationId"] is None
    assert row["afterSha"] == row["currentSha"] == hashlib.sha256(body).hexdigest()
    assert row["currentObservation"] == "MATCHES_SETTLED" and row["currentExists"] is True
    assert row["fileIdentity"]["fileId"] == str((workspace / "hello.py").stat().st_ino)
    assert row["fileIdentity"]["device"] == str((workspace / "hello.py").stat().st_dev)
    assert row["fileIdentity"]["size"] == len(body)
    assert "base64" not in json.dumps(view) and body.decode().strip() not in json.dumps(view)


@pytest.mark.parametrize("initial,final,before_exists,after_exists", [
    (b"old", b"new", True, True),
    (b"old", None, True, False),
    (b"same", b"same", True, True),
])
def test_bound_change_preserves_net_before_after(tmp_path, initial, final, before_exists, after_exists):
    store, workspace, _ = make_journal(tmp_path)
    (workspace / "file").write_bytes(initial)
    edit(store, workspace, "file", final, "inv")
    row = first(store)
    assert row["beforeExists"] is before_exists and row["afterExists"] is after_exists
    assert row["beforeSha"] == hashlib.sha256(initial).hexdigest()
    assert row["afterSha"] == (None if final is None else hashlib.sha256(final).hexdigest())
    assert row["currentObservation"] == "MATCHES_SETTLED"


def test_repeated_edits_keep_initial_bytes_and_all_invocations(tmp_path):
    store, workspace, _ = make_journal(tmp_path)
    edit(store, workspace, "file", b"first", "inv1")
    edit(store, workspace, "file", b"second", "inv2")
    edit(store, workspace, "file", None, "inv3")
    row = first(store)
    assert row["beforeExists"] is False and row["afterExists"] is False
    assert row["beforeSha"] is None and row["afterSha"] is None
    assert row["invocationIds"] == ["inv1", "inv2", "inv3"]
    assert row["confirmed"] and row["lineageComplete"]
    assert store.change_view()["items"][0]["state"] == "UNCHANGED"


def test_external_change_retains_historical_effect_and_hash(tmp_path):
    store, workspace, _ = make_journal(tmp_path)
    edit(store, workspace, "file", b"settled", "inv")
    before = first(store)
    (workspace / "file").write_bytes(b"external")
    changed = first(store)
    assert changed["confirmed"] and changed["afterSha"] == before["afterSha"]
    assert changed["currentObservation"] == "CHANGED"
    assert changed["currentSha"] == hashlib.sha256(b"external").hexdigest()
    (workspace / "file").unlink()
    missing = first(store)
    assert missing["afterExists"] is True and missing["currentExists"] is False
    assert missing["currentObservation"] == "MISSING" and missing["fileIdentity"] is None


def test_pending_edit_cannot_borrow_previous_confirmation(tmp_path):
    store, workspace, _ = make_journal(tmp_path)
    edit(store, workspace, "file", b"settled", "inv1")
    store.capture_before(workspace, ["file"], "apply_patch", invocation_id="inv2")
    row = first(store)
    assert row["confirmed"] is False and row["afterExists"] is None
    assert row["currentObservation"] == "UNAVAILABLE"
    assert row["invocationIds"] == ["inv1", "inv2"] and row["pendingInvocationId"] == "inv2"
    for identifier in (None, "inv1", "forged"):
        with pytest.raises(NativeEditJournalRefused, match="INVOCATION"):
            store.mark_applied(workspace, ["file"], invocation_id=identifier)


def test_bound_row_refuses_unbound_capture_or_reused_invocation(tmp_path):
    store, workspace, _ = make_journal(tmp_path)
    edit(store, workspace, "file", b"settled", "inv1")
    for identifier in (None, "inv1"):
        with pytest.raises(NativeEditJournalRefused, match="INVOCATION"):
            store.capture_before(workspace, ["file"], "apply_patch", invocation_id=identifier)
    assert first(store)["confirmed"]


def test_legacy_roundtrip_does_not_upgrade_or_rewrite_old_record(tmp_path):
    store, workspace, policy = make_journal(tmp_path)
    store.capture_before(workspace, ["legacy"], "apply_patch")
    (workspace / "legacy").write_bytes(b"legacy")
    store.mark_applied(workspace, ["legacy"])
    raw = store.path.read_bytes()
    reopened = NativeEditJournal(store.path, policy=policy, task_id="task", run_id="run")
    row = first(reopened)
    assert row["lineageComplete"] is False and row["invocationIds"] == []
    assert reopened.path.read_bytes() == raw
    stored = json.loads(raw)["body"]["records"][0]
    assert "invocationIds" not in stored and "pendingInvocationId" not in stored
    with pytest.raises(NativeEditJournalRefused, match="INVOCATION"):
        reopened.capture_before(workspace, ["legacy"], "apply_patch", invocation_id="new")


def test_bound_restart_preserves_binding_and_never_changes_file(tmp_path):
    store, workspace, policy = make_journal(tmp_path)
    edit(store, workspace, "file", b"settled", "inv")
    journal_bytes = store.path.read_bytes()
    reopened = NativeEditJournal(store.path, policy=policy, task_id="task", run_id="run")
    row = first(reopened)
    assert row["confirmed"] and row["invocationIds"] == ["inv"]
    assert reopened.path.read_bytes() == journal_bytes
    assert (workspace / "file").read_bytes() == b"settled"


def test_same_hash_replaced_file_is_changed_from_settled_identity(tmp_path):
    store, workspace, _ = make_journal(tmp_path)
    edit(store, workspace, "file", b"settled", "inv")
    original = first(store)["settledFileIdentity"]
    replacement = workspace / "replacement"
    replacement.write_bytes(b"settled")
    replacement.replace(workspace / "file")
    row = first(store)
    assert row["afterSha"] == row["currentSha"]
    assert row["settledFileIdentity"] == original
    assert row["fileIdentity"]["fileId"] != original["fileId"]
    assert row["currentObservation"] == "CHANGED"
    assert row["reason"] == "FILE_IDENTITY_CHANGED"


def test_bound_next_edit_refuses_same_hash_external_replacement(tmp_path):
    store, workspace, _ = make_journal(tmp_path)
    edit(store, workspace, "file", b"settled", "inv1")
    replacement = workspace / "replacement"
    replacement.write_bytes(b"settled")
    replacement.replace(workspace / "file")
    with pytest.raises(NativeEditJournalRefused, match="EXTERNAL_EDIT_CONFLICT"):
        store.capture_before(workspace, ["file"], "apply_patch", invocation_id="inv2")
    assert first(store)["invocationIds"] == ["inv1"]


def test_workspace_replaced_at_same_path_cannot_borrow_original_identity(tmp_path):
    store, workspace, _ = make_journal(tmp_path)
    edit(store, workspace, "file", b"settled", "inv")
    original = store.delivery_view()["workspaceIdentity"]
    workspace.rename(tmp_path / "old-workspace")
    workspace.mkdir()
    (workspace / "file").write_bytes(b"settled")
    view = store.delivery_view()
    assert view["workspaceIdentity"] == original and view["workspaceIdentityMatches"] is False
    row = view["items"][0]
    assert row["confirmed"] and row["afterSha"] == hashlib.sha256(b"settled").hexdigest()
    assert row["currentObservation"] == "UNAVAILABLE" and row["reason"] == "WORKSPACE_IDENTITY_CHANGED"
    assert row["currentSha"] is None and row["fileIdentity"] is None


def test_restored_bound_row_cannot_attribute_rollback_to_original_edit(tmp_path):
    store, workspace, _ = make_journal(tmp_path)
    (workspace / "file").write_bytes(b"before")
    edit(store, workspace, "file", b"after", "inv")
    (workspace / "file").write_bytes(b"before")
    store.mark_restored("file")
    row = first(store)
    assert row["invocationIds"] == [] and row["lineageComplete"] is False
    assert row["reason"] == "LINEAGE_INCOMPLETE"


def test_confirmation_refuses_bytes_different_from_actual_native_effect(tmp_path):
    store, workspace, _ = make_journal(tmp_path)
    store.capture_before(workspace, ["file"], "apply_patch", invocation_id="inv")
    (workspace / "file").write_bytes(b"intervening external bytes")
    expected = {"file": {"sha": hashlib.sha256(b"native effect bytes").hexdigest(), "exists": True}}
    with pytest.raises(NativeEditJournalRefused, match="AFTER_OBSERVATION_MISMATCH"):
        store.mark_applied(workspace, ["file"], invocation_id="inv", expected_after=expected)
    row = first(store)
    assert row["confirmed"] is False and row["pendingInvocationId"] == "inv"


@pytest.mark.parametrize("expected", [{}, {"other": {"sha": None, "exists": False}},
    {"file": {"sha": "invalid", "exists": True}}, {"file": {"sha": None, "exists": True}}])
def test_confirmation_refuses_malformed_native_expected_after(tmp_path, expected):
    store, workspace, _ = make_journal(tmp_path)
    store.capture_before(workspace, ["file"], "apply_patch", invocation_id="inv")
    (workspace / "file").write_bytes(b"effect")
    with pytest.raises(NativeEditJournalRefused, match="AFTER_OBSERVATION_INVALID"):
        store.mark_applied(workspace, ["file"], invocation_id="inv", expected_after=expected)
    assert first(store)["confirmed"] is False


def test_confirmation_accepts_matching_native_expected_after(tmp_path):
    store, workspace, _ = make_journal(tmp_path)
    store.capture_before(workspace, ["file"], "apply_patch", invocation_id="inv")
    body = b"native effect"
    (workspace / "file").write_bytes(body)
    store.mark_applied(workspace, ["file"], invocation_id="inv",
        expected_after={"file": {"sha": hashlib.sha256(body).hexdigest(), "exists": True}})
    assert first(store)["confirmed"] is True


@pytest.mark.parametrize("bad", ["", " ", "\x00", "x" * 4097, 1])
def test_invalid_invocation_refused_before_capture(tmp_path, bad):
    store, workspace, _ = make_journal(tmp_path)
    with pytest.raises(NativeEditJournalRefused, match="INVOCATION"):
        store.capture_before(workspace, ["file"], "apply_patch", invocation_id=bad)
    assert not store.path.exists() and not (workspace / "file").exists()
