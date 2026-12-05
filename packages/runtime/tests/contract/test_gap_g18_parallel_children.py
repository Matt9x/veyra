"""G18 production admission and Windows publication boundary."""

import hashlib
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

from zonghe_runtime.runtime import process_isolation
from zonghe_runtime.runtime.durability import safe_run_component
from zonghe_runtime.runtime.native_child import coding_children_snapshot
from zonghe_runtime.runtime.native_edit_journal import (
    coding_publish_observer, publish_coding_transaction, recover_coding_transaction,
)
from zonghe_runtime.runtime.process_isolation import (
    CodingPublishRefused, coding_publish_guard, provision_local_coding_publish_state,
)
from zonghe_runtime.runtime.tool_catalog import build_catalog, coding_batch_descriptor

FIXTURE_OWNER_RIGHTS = "S-1-3-4"


def _advisory_supply(tmp_path):
    from phase2b_parallel import prepare_supply

    configured = os.environ.get("ZONGHE_G03_RUNTIME")
    return (Path(configured) if configured else
            Path(prepare_supply(tmp_path / "g03-supply")["interpreter_path"]).parent)


@pytest.mark.legacy
@pytest.mark.skipif(os.name != "nt", reason="requires Windows AppContainer and native publication")
def test_child_advisory_pass_cannot_pass_failing_parent_check_after_merge(tmp_path):
    from phase2b_parallel import run_arm

    result = run_arm(tmp_path, "parallel", None, _advisory_supply(tmp_path), parent_failure=True)
    assert result["expected_bytes"], result
    assert result["verdict"] != "PASS", result
    assert result["checks"] and 1 in result["checks"], result
    assert len(result["coding_children"]) == 2
    assert all(row["mergeState"] == "merged" for row in result["coding_children"]), result
    assert len(result["child_checks"]) == 2
    assert all(row["status"] == "PASS" and row["reclaimed"] and len(row["refs"]) == 1
               for row in result["child_checks"]), result


@pytest.mark.legacy
@pytest.mark.skipif(os.name != "nt", reason="requires Windows AppContainer and native publication")
def test_confirmed_local_batch_cancel_signals_both_children_without_publication(tmp_path):
    from phase2b_parallel import run_arm

    result = run_arm(tmp_path, "parallel", None, _advisory_supply(tmp_path), scenario="cancel")
    assert result["fixture_cancelled_transports"] == ["alpha.py", "beta.py"], result
    assert result["fixture_values"] == {"alpha.py": "VALUE = 0\n", "beta.py": "VALUE = 0\n"}
    assert result["verdict"] != "PASS" and result["checks"] == [], result
    assert len(result["coding_children"]) == 2
    assert all(row["mergeState"] != "merged" for row in result["coding_children"]), result


@pytest.mark.legacy
@pytest.mark.skipif(os.name != "nt", reason="requires Windows AppContainer and native publication")
def test_exhausted_child_cannot_publish_or_consume_its_siblings_slot(tmp_path):
    from phase2b_parallel import run_arm

    result = run_arm(tmp_path, "parallel", None, _advisory_supply(tmp_path), scenario="exhausted")
    assert result["fixture_child_requests"] == {"alpha.py": 3, "beta.py": 2}, result
    alpha, beta = result["coding_children"]
    assert alpha["mergeState"] != "merged" and beta["mergeState"] == "merged", result
    assert result["fixture_values"] == {"alpha.py": "VALUE = 0\n", "beta.py": "VALUE = 22\n"}
    assert alpha["usage"] is not None and alpha["usage"]["tool_calls"] == 2, result
    assert result["verdict"] != "PASS", result


def test_shared_workspace_refuses_before_publish_and_keeps_every_byte(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    originals = {"a.py": b"a = 1\n", "b.py": b"b = 2\n"}
    for name, content in originals.items():
        (workspace / name).write_bytes(content)
    before = {name: hashlib.sha256(content).hexdigest() for name, content in originals.items()}

    with pytest.raises(CodingPublishRefused) as refusal:
        with coding_publish_guard(workspace, "S-1-5-80-1-2-3-4-5"):
            pytest.fail("a shared workspace obtained managed publication authority")

    assert refusal.value.code == "MERGE_ATOMICITY_UNAVAILABLE"
    assert {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in workspace.iterdir()} == before
    assert {path.name for path in tmp_path.iterdir()} == {"workspace"}


def test_opt_in_batch_does_not_expand_the_default_tool_or_pure_read_parallel_surface():
    manifest = build_catalog()
    assert manifest.get("delegate_subagent") is not None
    assert manifest.get("delegate_coding_batch") is None
    descriptor = coding_batch_descriptor()
    assert descriptor.tool_id == "delegate_coding_batch"
    assert descriptor.concurrent_safe is False
    assert [argument.name for argument in descriptor.arguments] == ["children"]


@pytest.fixture
def windows_transaction_fixture(tmp_path, monkeypatch):
    if os.name != "nt":
        pytest.skip("the transaction uses Windows handle-based moves")
    # Exercise actual Win32 I/O, rollback, and base drift independently of
    # credentialed service provisioning. Token/ACL checks are tested separately.
    monkeypatch.setattr(process_isolation, "_publisher_token", lambda sid: None)
    monkeypatch.setattr(process_isolation, "_publisher_acl", lambda *args, **kwargs: None)
    workspace, state_dir = tmp_path / "workspace", tmp_path / "state"
    workspace.mkdir()
    state_dir.mkdir()
    originals = {"a.py": b"a = 1\n", "b.py": b"b = 2\n"}
    for name, body in originals.items():
        (workspace / name).write_bytes(body)
    updated = {name: body.replace(b" = ", b" = -") for name, body in originals.items()}
    changes = [
        {"path": name, "before_sha256": hashlib.sha256(originals[name]).hexdigest(),
         "after_sha256": hashlib.sha256(body).hexdigest(), "content": body}
        for name, body in updated.items()
    ]
    return workspace, state_dir, originals, changes


def test_win32_files_publish_and_identical_recovery_keeps_the_known_postimage(windows_transaction_fixture):
    workspace, state, _, changes = windows_transaction_fixture
    receipt = publish_coding_transaction(workspace, state, "g18-unit-commit", changes, FIXTURE_OWNER_RIGHTS,
                                         managed_anchor=workspace.parent)
    assert receipt["state"] == "COMMITTED"
    assert recover_coding_transaction(workspace, state, FIXTURE_OWNER_RIGHTS,
                                      managed_anchor=workspace.parent) == receipt
    assert {(workspace / change["path"]).read_bytes() for change in changes} == {row["content"] for row in changes}


def test_win32_parent_preimage_drift_preserves_user_change(windows_transaction_fixture):
    workspace, state, originals, changes = windows_transaction_fixture
    (workspace / "b.py").write_bytes(b"user edit")
    with pytest.raises(CodingPublishRefused, match="CHILD_MERGE_BASE_CHANGED"):
        publish_coding_transaction(workspace, state, "g18-unit-drift", changes, FIXTURE_OWNER_RIGHTS)
    assert (workspace / "a.py").read_bytes() == originals["a.py"]
    assert (workspace / "b.py").read_bytes() == b"user edit"


def test_win32_middle_rename_failure_restores_all_preimages(windows_transaction_fixture, monkeypatch):
    workspace, state, originals, changes = windows_transaction_fixture
    original_move = process_isolation._CodingPublishNamespace.move_file
    faulted = False

    def fail_second_file(self, handle, destination):
        nonlocal faulted
        if destination == workspace / "b.py" and not faulted:
            faulted = True
            raise OSError("injected rename failure")
        return original_move(self, handle, destination)

    monkeypatch.setattr(process_isolation._CodingPublishNamespace, "move_file", fail_second_file)
    with pytest.raises(CodingPublishRefused, match="CHILD_MERGE_WRITE_FAILED"):
        publish_coding_transaction(workspace, state, "g18-unit-rollback", changes, FIXTURE_OWNER_RIGHTS)
    assert faulted
    assert recover_coding_transaction(workspace, state, FIXTURE_OWNER_RIGHTS)["state"] == "ROLLED_BACK"
    assert {name: (workspace / name).read_bytes() for name in originals} == originals


LOCAL_PUBLISH_OPTIONS = {"publish_mode": "local_owner_handle_lock"}


@pytest.fixture
def local_windows_publish_fixture():
    if os.name != "nt":
        pytest.skip("local owner publication requires Windows")
    # A hosted TEMP value can be an 8.3 spelling. Supply the fixture's physical path
    # so the live publisher still detects aliases within its managed namespace.
    temp_root = Path(os.environ["TEMP"]).resolve(strict=True)
    with TemporaryDirectory(prefix="phase2b-s1b-", dir=temp_root) as directory:
        root = Path(directory)
        workspace, state = root / "workspace", root / "state"
        workspace.mkdir()
        provision_local_coding_publish_state(workspace, state)
        before = {"a.py": b"a = 1\n", "b.py": b"b = 2\n"}
        for name, data in before.items():
            (workspace / name).write_bytes(data)
        rows = []
        for name, data in before.items():
            changed = data.replace(b" = ", b" = -")
            rows.append({"path": name, "before_sha256": hashlib.sha256(data).hexdigest(),
                         "after_sha256": hashlib.sha256(changed).hexdigest(), "content": changed})
        yield workspace, state, before, rows


def test_local_publisher_uses_real_windows_guard_and_records_mode(local_windows_publish_fixture):
    workspace, state, _, rows = local_windows_publish_fixture
    with pytest.raises(CodingPublishRefused, match="MERGE_ATOMICITY_UNAVAILABLE"):
        publish_coding_transaction(workspace, state, "local-explicit-sid", rows,
                                   "S-1-5-80-1-2-3-4-5", **LOCAL_PUBLISH_OPTIONS)
    assert not list(state.iterdir())
    receipt = publish_coding_transaction(workspace, state, "local-commit", rows,
                                         managed_anchor=workspace.parent, **LOCAL_PUBLISH_OPTIONS)
    assert receipt["state"] == "COMMITTED"
    assert receipt["publish_isolation_mode"] == "local_owner_handle_lock"
    with coding_publish_observer(workspace, state, managed_anchor=workspace.parent,
                                 **LOCAL_PUBLISH_OPTIONS) as observed:
        assert observed == receipt
        assert {row["path"]: (workspace / row["path"]).read_bytes() for row in rows} == {
            row["path"]: row["content"] for row in rows
        }


def test_local_publisher_preserves_preimage_drift(local_windows_publish_fixture):
    workspace, state, before, rows = local_windows_publish_fixture
    (workspace / "b.py").write_bytes(b"edit after fork")
    with pytest.raises(CodingPublishRefused, match="CHILD_MERGE_BASE_CHANGED"):
        publish_coding_transaction(workspace, state, "local-drift", rows, **LOCAL_PUBLISH_OPTIONS)
    assert (workspace / "a.py").read_bytes() == before["a.py"]
    assert (workspace / "b.py").read_bytes() == b"edit after fork"
    assert not list(state.glob("*.json"))


def test_local_publisher_refuses_real_conflicting_target_handle(local_windows_publish_fixture):
    workspace, state, before, rows = local_windows_publish_fixture
    with (workspace / "b.py").open("r+b"):
        with pytest.raises(CodingPublishRefused, match="MERGE_ATOMICITY_UNAVAILABLE"):
            publish_coding_transaction(workspace, state, "local-file-held", rows, **LOCAL_PUBLISH_OPTIONS)
    assert {name: (workspace / name).read_bytes() for name in before} == before
    assert not list(state.glob("*.json"))


def test_local_publisher_observer_holds_exclusive_state_lease(local_windows_publish_fixture):
    workspace, state, before, rows = local_windows_publish_fixture
    with coding_publish_observer(workspace, state, **LOCAL_PUBLISH_OPTIONS) as receipt:
        assert receipt is None
        with pytest.raises(CodingPublishRefused, match="MERGE_ATOMICITY_UNAVAILABLE"):
            publish_coding_transaction(workspace, state, "local-held-lease", rows, **LOCAL_PUBLISH_OPTIONS)
    assert {name: (workspace / name).read_bytes() for name in before} == before


@pytest.mark.parametrize("linked", ("hardlink", "alternate_stream"))
def test_local_publisher_refuses_unsupported_target_storage(local_windows_publish_fixture, linked):
    workspace, state, before, rows = local_windows_publish_fixture
    target = workspace / "b.py"
    if linked == "hardlink":
        os.link(target, workspace / "alias.py")
    else:
        Path(str(target) + ":extra").write_bytes(b"preserved stream")
    with pytest.raises(CodingPublishRefused, match="MERGE_ATOMICITY_UNAVAILABLE"):
        publish_coding_transaction(workspace, state, "local-unsupported-storage", rows, **LOCAL_PUBLISH_OPTIONS)
    assert {name: (workspace / name).read_bytes() for name in before} == before
    assert not list(state.glob("*.json"))


def test_local_publisher_refuses_journal_from_other_boundary(local_windows_publish_fixture):
    workspace, state, _, rows = local_windows_publish_fixture
    publish_coding_transaction(workspace, state, "local-legacy-mismatch", rows, **LOCAL_PUBLISH_OPTIONS)
    journal, = state.glob("*.json")
    body = json.loads(journal.read_bytes())["body"]
    body.pop("publish_isolation_mode")
    body["version"] = 1
    payload = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    journal.write_text(json.dumps({"body": body, "sha256": hashlib.sha256(payload).hexdigest()}), encoding="utf-8")
    with pytest.raises(CodingPublishRefused, match="MERGE_RECOVERY_REQUIRED"):
        recover_coding_transaction(workspace, state, **LOCAL_PUBLISH_OPTIONS)


def test_local_publisher_rolls_back_after_second_file_rename_failure(local_windows_publish_fixture, monkeypatch):
    workspace, state, before, rows = local_windows_publish_fixture
    move_file = process_isolation._CodingPublishNamespace.move_file
    failed = False

    def fail_second(self, source, destination):
        nonlocal failed
        if destination == workspace / "b.py" and not failed:
            failed = True
            raise OSError("injected rename failure")
        return move_file(self, source, destination)

    monkeypatch.setattr(process_isolation._CodingPublishNamespace, "move_file", fail_second)
    with pytest.raises(CodingPublishRefused, match="CHILD_MERGE_WRITE_FAILED"):
        publish_coding_transaction(workspace, state, "local-rollback", rows, **LOCAL_PUBLISH_OPTIONS)
    assert failed
    assert {name: (workspace / name).read_bytes() for name in before} == before
    recovery = recover_coding_transaction(workspace, state, **LOCAL_PUBLISH_OPTIONS)
    assert recovery["state"] == "ROLLED_BACK" and recovery["publish_isolation_mode"] == "local_owner_handle_lock"


def test_local_publisher_blocks_observers_while_recovery_is_unknown(local_windows_publish_fixture, monkeypatch):
    workspace, state, before, rows = local_windows_publish_fixture
    move_file = process_isolation._CodingPublishNamespace.move_file
    failed = False

    def fail_publish_and_recovery(self, source, destination):
        nonlocal failed
        if destination == workspace / "b.py":
            failed = True
            raise OSError("injected rename failure during publish and recovery")
        return move_file(self, source, destination)

    with monkeypatch.context() as fault:
        fault.setattr(process_isolation._CodingPublishNamespace, "move_file", fail_publish_and_recovery)
        with pytest.raises(CodingPublishRefused, match="MERGE_RECOVERY_REQUIRED"):
            publish_coding_transaction(workspace, state, "local-recovery", rows, **LOCAL_PUBLISH_OPTIONS)
        assert failed
        with pytest.raises(CodingPublishRefused, match="MERGE_RECOVERY_REQUIRED"):
            with coding_publish_observer(workspace, state, **LOCAL_PUBLISH_OPTIONS):
                pytest.fail("an observer accessed a partially settled workspace")
    assert recover_coding_transaction(workspace, state, **LOCAL_PUBLISH_OPTIONS)["state"] == "ROLLED_BACK"
    assert {name: (workspace / name).read_bytes() for name in before} == before


def test_restarted_projection_never_replays_or_relabels_inflight_children(tmp_path):
    run_id = "desktop-test:native"
    batch_id = "coding-" + "a" * 64
    storage = tmp_path / safe_run_component(run_id) / "coding-children"
    storage.mkdir(parents=True)
    bounds = dict(requests=2, tool_calls=1, tokens=256, output_bytes=4096, wall_seconds=30)
    restored = [dict(runId=run_id, batchId=batch_id, childId=f"{batch_id}-{index}",
                     writePaths=[f"child-{index}.py"], status="running", budgetLimit=bounds,
                     usage=None, mergeState="pending", reason=None) for index in range(2)]
    ledger = storage / f"{batch_id}.json"
    ledger.write_text(json.dumps(restored), encoding="utf-8")
    original = ledger.read_bytes()
    visible = coding_children_snapshot(tmp_path, run_id)
    assert len(visible) == 2
    assert all(row["status"] == row["mergeState"] == "unknown" and row["usage"] is None
               and row["reason"] == "CHILD_RECOVERY_REQUIRED" for row in visible)
    assert coding_children_snapshot(tmp_path, "desktop-other:native") == []
    assert ledger.read_bytes() == original
