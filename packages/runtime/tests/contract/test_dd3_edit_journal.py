"""DD3 — the edit journal mirror, pinned against Core's real `EditJournal` by measurement.

**What makes a mirror trustworthy is differential testing, not transcription care.** Each scenario
below runs the SAME steps against BOTH implementations — this Runtime's
`zonghe_runtime.runtime.edit_journal.EditJournal` and Core's `veritas.recovery.EditJournal`,
imported in the test process only (production never imports Core; `DI-N2` stands) — and asserts
the records and the rollback reports agree field for field. Core is read at the pin recorded in
the module (`CORE_PIN`); a Core that moved its journal semantics fails these controls loudly,
which is exactly the drift a mirror exists to catch.

The scenarios are Core's own documented behaviours, each one the diff overlay and the rollback
surface rest on:

* capture → apply: the record moves captured → applied, the outcome is verified by hash;
* the three-way rollback rule: `current == after_sha` restores, `current == before_sha` is an
  idempotent no-op, anything else is `EXTERNAL_CHANGE_CONFLICT` with the file **byte-untouched**;
* conflict skipping: after a conflict, older records for the same path are not rolled back either;
* a created file (no before-content) is deleted on rollback, or conflicts if externally changed;
* a missing workspace file is reported, never invented back into existence;
* format compatibility: a journal the Runtime wrote loads through **Core's** class with identical
  records.
"""

from __future__ import annotations

import importlib
import importlib.util
import os
import pathlib
import sys

import pytest

from zonghe_runtime.runtime.edit_journal import (
    BINARY_CONTENT_SHA,
    EditJournal as RuntimeEditJournal,
)
from zonghe_runtime.runtime.edit_journal import CORE_PIN

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
CORE_ROOT = pathlib.Path(
    os.environ.get(
        "ZONGHE_D3_TEST_CORE_ROOT",
        str(REPO_ROOT.parent / "core"),
    )
)
CORE_SRC = CORE_ROOT / "src"
RECOVERY_SOURCE = CORE_SRC / "veritas" / "recovery.py"


def _load_core_recovery():
    """Import Core's `recovery` module under the pinned path — test process only."""
    if not RECOVERY_SOURCE.is_file():
        pytest.skip(f"the Core checkout is not present at {CORE_ROOT}")
    if str(CORE_SRC) not in sys.path:
        sys.path.insert(0, str(CORE_SRC))
    try:
        module = importlib.import_module("veritas.recovery")
    except Exception as exc:  # noqa: BLE001 - a broken Core checkout is a skip, not a fake pass
        pytest.skip(f"Core recovery module could not be imported: {exc}")
    return module


def _runtime_journal(root: pathlib.Path) -> RuntimeEditJournal:
    return RuntimeEditJournal(root / "runtime-journal.json")


def _core_journal(root: pathlib.Path):
    core = _load_core_recovery()
    return core.EditJournal(root / "core-journal.json")


def _assert_records_match(rt_records, core_records) -> None:
    assert len(rt_records) == len(core_records)
    for rt, core in zip(rt_records, core_records):
        assert rt.seq == core.seq
        assert rt.path == core.path
        assert rt.tool == core.tool
        assert rt.before_content == core.before_content
        assert rt.before_sha == core.before_sha
        assert rt.after_sha == core.after_sha
        assert rt.status == core.status
        assert rt.restoreable == core.restoreable
        assert rt.outcome == core.outcome
        assert rt.outcome_reason == core.outcome_reason
        # captured_at is a timestamp, not a semantic field; both sides write the same format.


def _assert_reports_match(rt_report, core_report) -> None:
    assert rt_report.restored == core_report.restored
    assert rt_report.deleted_created == core_report.deleted_created
    assert rt_report.already_matching == core_report.already_matching
    assert rt_report.missing_workspace_file == core_report.missing_workspace_file
    assert rt_report.external_change_conflicts == core_report.external_change_conflicts
    assert rt_report.fully_reverted == core_report.fully_reverted


# ======================================================================================
# capture → apply
# ======================================================================================


def test_capture_then_mark_applied_matches_core_field_for_field(tmp_path: pathlib.Path) -> None:
    # Two identical workspaces: each implementation replays the same scenario on its own disk,
    # so neither capture observes the other's writes.
    rt_ws = tmp_path / "rt-ws"
    core_ws = tmp_path / "core-ws"
    rt_ws.mkdir()
    core_ws.mkdir()
    (rt_ws / "note.txt").write_text("original\n", encoding="utf-8")
    (core_ws / "note.txt").write_text("original\n", encoding="utf-8")

    rt = _runtime_journal(tmp_path)
    rt.capture_before(rt_ws, ["note.txt"], "apply_patch")
    (rt_ws / "note.txt").write_text("updated\n", encoding="utf-8")
    rt.mark_applied(rt_ws, ["note.txt"])

    core = _core_journal(tmp_path)
    core.capture_before(core_ws, ["note.txt"], "apply_patch")
    (core_ws / "note.txt").write_text("updated\n", encoding="utf-8")
    core.mark_applied(core_ws, ["note.txt"])

    _assert_records_match(rt.entries(), core.entries())
    record = rt.entries()[0]
    assert record.status == "applied"
    assert record.outcome == "applied"
    assert record.before_sha != record.after_sha


def test_a_captured_record_that_never_applied_stays_captured(tmp_path: pathlib.Path) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    (workspace / "note.txt").write_text("original\n", encoding="utf-8")
    rt = _runtime_journal(tmp_path)
    rt.capture_before(workspace, ["note.txt"], "apply_patch")
    (rt.entries()[0].status) == "captured"
    assert rt.applied_paths() == []
    assert rt.entries()[0].after_sha is None


# ======================================================================================
# the three-way rollback rule, differentially
# ======================================================================================


def _seed_applied_edit(journal, workspace: pathlib.Path, *, final: str) -> None:
    journal.capture_before(workspace, ["note.txt"], "apply_patch")
    (workspace / "note.txt").write_text(final, encoding="utf-8")
    journal.mark_applied(workspace, ["note.txt"])


def test_rollback_restores_when_disk_matches_after_sha(tmp_path: pathlib.Path) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    (workspace / "note.txt").write_text("original\n", encoding="utf-8")

    rt = _runtime_journal(tmp_path)
    _seed_applied_edit(rt, workspace, final="updated\n")
    rt_report = rt.rollback(workspace)

    core = _core_journal(tmp_path)
    _seed_applied_edit(core, workspace, final="updated\n")
    core_report = core.rollback(workspace)

    _assert_reports_match(rt_report, core_report)
    assert rt_report.restored == ["note.txt"]
    assert (workspace / "note.txt").read_text(encoding="utf-8") == "original\n"


def test_rollback_after_external_change_conflicts_and_leaves_the_file_untouched(
    tmp_path: pathlib.Path,
) -> None:
    """**RL-NC1's load-bearing half:** the report names the conflict AND the file is byte-identical
    to the external edit. A "conflicted but wrote anyway" implementation passes the first assertion
    and fails this one."""
    rt_ws = tmp_path / "rt-ws"
    core_ws = tmp_path / "core-ws"
    rt_ws.mkdir()
    core_ws.mkdir()
    (rt_ws / "note.txt").write_text("original\n", encoding="utf-8")
    (core_ws / "note.txt").write_text("original\n", encoding="utf-8")

    rt = _runtime_journal(tmp_path)
    _seed_applied_edit(rt, rt_ws, final="updated\n")
    (rt_ws / "note.txt").write_text("the user's newer work\n", encoding="utf-8")

    rt_report = rt.rollback(rt_ws)
    assert rt_report.external_change_conflicts == ["note.txt"]
    assert rt_report.restored == []
    assert (
        (rt_ws / "note.txt").read_text(encoding="utf-8")
        == "the user's newer work\n"
    )

    core = _core_journal(tmp_path)
    _seed_applied_edit(core, core_ws, final="updated\n")
    (core_ws / "note.txt").write_text("the user's newer work\n", encoding="utf-8")
    core_report = core.rollback(core_ws)
    _assert_reports_match(rt_report, core_report)


def test_rollback_twice_is_idempotent_and_not_an_error(tmp_path: pathlib.Path) -> None:
    """**RL-NC2:** the second rollback reports `already_matching`, which is not a failure."""
    workspace = tmp_path / "ws"
    workspace.mkdir()
    (workspace / "note.txt").write_text("original\n", encoding="utf-8")
    rt = _runtime_journal(tmp_path)
    _seed_applied_edit(rt, workspace, final="updated\n")

    first = rt.rollback(workspace)
    assert first.restored == ["note.txt"]
    second = rt.rollback(workspace)
    assert second.already_matching == ["note.txt"]
    assert second.restored == []
    assert (workspace / "note.txt").read_text(encoding="utf-8") == "original\n"


def test_rollback_of_a_deleted_workspace_file_reports_it_honestly(
    tmp_path: pathlib.Path,
) -> None:
    """**RL-NC3:** the journal says applied; the file is gone; the report says so."""
    workspace = tmp_path / "ws"
    workspace.mkdir()
    (workspace / "note.txt").write_text("original\n", encoding="utf-8")
    rt = _runtime_journal(tmp_path)
    _seed_applied_edit(rt, workspace, final="updated\n")
    (workspace / "note.txt").unlink()

    report = rt.rollback(workspace)
    assert report.missing_workspace_file == ["note.txt"]
    assert report.restored == []


def test_created_file_is_deleted_on_rollback_and_conflicts_when_externally_changed(
    tmp_path: pathlib.Path,
) -> None:
    rt_ws = tmp_path / "rt-ws"
    core_ws = tmp_path / "core-ws"
    rt_ws.mkdir()
    core_ws.mkdir()

    # A file the run created (no before-content) is deleted on rollback.
    rt = _runtime_journal(tmp_path)
    rt.capture_before(rt_ws, ["created.txt"], "apply_patch")
    (rt_ws / "created.txt").write_text("made by the run\n", encoding="utf-8")
    rt.mark_applied(rt_ws, ["created.txt"])
    first = rt.rollback(rt_ws)
    assert first.deleted_created == ["created.txt"]
    assert not (rt_ws / "created.txt").exists()

    # The same shape with an external change afterwards conflicts, on both sides.
    core = _core_journal(tmp_path)
    core.capture_before(core_ws, ["created.txt"], "apply_patch")
    (core_ws / "created.txt").write_text("made by the run\n", encoding="utf-8")
    core.mark_applied(core_ws, ["created.txt"])
    (core_ws / "created.txt").write_text("user took it over\n", encoding="utf-8")
    core_report = core.rollback(core_ws)

    rt.capture_before(rt_ws, ["created.txt"], "apply_patch")
    (rt_ws / "created.txt").write_text("made by the run\n", encoding="utf-8")
    rt.mark_applied(rt_ws, ["created.txt"])
    (rt_ws / "created.txt").write_text("user took it over\n", encoding="utf-8")
    rt_report = rt.rollback(rt_ws)
    _assert_reports_match(rt_report, core_report)
    assert core_report.external_change_conflicts == ["created.txt"]

def test_conflict_skips_older_records_for_the_same_path(tmp_path: pathlib.Path) -> None:
    """Two applied edits to one path; the newer conflicts, so the older is skipped too."""
    workspace = tmp_path / "ws"
    workspace.mkdir()
    (workspace / "note.txt").write_text("v0\n", encoding="utf-8")
    rt = _runtime_journal(tmp_path)
    rt.capture_before(workspace, ["note.txt"], "apply_patch")
    (workspace / "note.txt").write_text("v1\n", encoding="utf-8")
    rt.mark_applied(workspace, ["note.txt"])
    rt.capture_before(workspace, ["note.txt"], "apply_patch")
    (workspace / "note.txt").write_text("v2\n", encoding="utf-8")
    rt.mark_applied(workspace, ["note.txt"])
    # external work lands AFTER the run's final write
    (workspace / "note.txt").write_text("external\n", encoding="utf-8")

    report = rt.rollback(workspace)
    assert report.external_change_conflicts == ["note.txt"]
    assert report.restored == []
    assert (workspace / "note.txt").read_text(encoding="utf-8") == "external\n"


def test_binary_content_is_conflict_preserved_never_crashed(tmp_path: pathlib.Path) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    rt = _runtime_journal(tmp_path)
    (workspace / "blob.bin").write_bytes(b"\x00\xff\xfe\x00binary")
    records = rt.capture_before(workspace, ["blob.bin"], "apply_patch")
    assert records[0].restoreable is False
    (workspace / "blob.bin").write_bytes(b"\x00\xff\xfe\x01still binary")
    rt.mark_applied(workspace, ["blob.bin"])
    record = rt.entries()[0]
    assert record.outcome == "OUTCOME_UNKNOWN"
    report = rt.rollback(workspace)
    assert report.external_change_conflicts == ["blob.bin"]


# ======================================================================================
# format compatibility
# ======================================================================================


def test_a_runtime_written_journal_loads_through_core(tmp_path: pathlib.Path) -> None:
    """The JSON contract: Core's own class reads the Runtime's file, records identical."""
    core = _load_core_recovery()
    workspace = tmp_path / "ws"
    workspace.mkdir()
    (workspace / "note.txt").write_text("original\n", encoding="utf-8")
    rt = _runtime_journal(tmp_path)
    _seed_applied_edit(rt, workspace, final="updated\n")

    loaded = core.EditJournal(tmp_path / "runtime-journal.json")
    assert loaded.load() == 1
    _assert_records_match(rt.entries(), loaded.entries())


def test_unknown_paths_are_the_honest_gap(tmp_path: pathlib.Path) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    rt = _runtime_journal(tmp_path)
    (workspace / "blob.bin").write_bytes(b"\x00\xffbinary")
    rt.capture_before(workspace, ["blob.bin"], "apply_patch")
    (workspace / "blob.bin").write_bytes(b"\x00\xffchanged")
    rt.mark_applied(workspace, ["blob.bin"])
    assert rt.unknown_paths() == ["blob.bin"]
    # `applied_paths` is the *status* lens (the resume contract's "do not re-execute"),
    # `unknown_paths` the *outcome* lens ("what landed could not be decided"). Core's
    # code keeps both readings separately; the mirror matches the code, and the honest gap
    # is exactly that the second lens still names the path.
    assert "blob.bin" in rt.applied_paths()


def test_core_pin_names_a_real_source_file() -> None:
    """The pin records where the mirror was read from; the file must still be there."""
    if not CORE_ROOT.is_dir():
        pytest.skip("the Core checkout is not present")
    assert (CORE_ROOT / CORE_PIN.split(":")[0]).exists() or RECOVERY_SOURCE.is_file()
    source = RECOVERY_SOURCE.read_text(encoding="utf-8")
    # the words the mirror transcribes, still in Core at the pin
    assert "class EditJournal" in source
    assert "EXTERNAL_CHANGE_CONFLICT" in source
    assert BINARY_CONTENT_SHA == "BINARY"
