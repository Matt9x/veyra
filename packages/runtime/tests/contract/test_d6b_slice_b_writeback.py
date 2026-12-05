"""D6b slice B — ControlledWriteback: journal-first, scope/preimage/cap refusals.

Plan: docs/upgrade/D6B-G03.5-SYSTEM-PERMISSION-PLAN-2026-11-11.md §2 (切片 B：受控写回).

Positive: an allowed-path write lands exactly, journal settles SETTLED_KNOWN and the
on-disk digest reconciles.
Negatives (all BEFORE any target byte changes): absolute path, parent traversal,
protected/tests path, path outside allowed_paths, byte cap, preimage conflict,
missing target. Each must be a NAMED refusal, never silent.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from unittest import mock

import pytest

from zonghe_runtime.runtime.process_isolation import (
    WRITEBACK_BYTE_CAP,
    ControlledWriteback,
    WritebackRefused,
)


def _rig(tmp_path: Path, *, allowed=("src/app.py",), protected=()):
    ws = tmp_path / "workspace"
    (ws / "src").mkdir(parents=True)
    (ws / "tests").mkdir()
    (ws / "src" / "app.py").write_bytes(b"def value():\n    return 1\n")
    (ws / "tests" / "test_app.py").write_bytes(b"assert True\n")
    journal = tmp_path / "journal"
    journal.mkdir()
    cw = ControlledWriteback(ws, set(allowed), set(protected), journal)
    return ws, journal, cw


def test_allowed_write_settles_known_and_journal_is_durable(tmp_path):
    ws, journal, cw = _rig(tmp_path)
    pre = (ws / "src" / "app.py").read_bytes()
    new = b"def value():\n    return 2\n"

    result = cw.write("src/app.py", new, preimage=pre)

    assert result["state"] == "SETTLED_KNOWN"
    assert result["on_disk_digest_matches"] is True
    assert (ws / "src" / "app.py").read_bytes() == new
    files = list(journal.glob("*.json"))
    assert len(files) == 1
    rec = json.loads(files[0].read_text(encoding="utf-8"))
    assert rec["state"] == "SETTLED_KNOWN"
    assert rec["target"] == "src/app.py"
    assert rec["planned_sha256"] == hashlib.sha256(new).hexdigest()
    assert rec["preimage_sha256"] == hashlib.sha256(pre).hexdigest()
    assert rec["bytes"] == len(new)


def test_journal_record_exists_as_pending_before_the_single_actual_write(tmp_path):
    ws, journal, cw = _rig(tmp_path)
    pre = (ws / "src" / "app.py").read_bytes()
    seen: list[dict] = []

    real_write_bytes = Path.write_bytes

    def spy(self, data):
        # Called only by the one target write; the journal uses write_text.
        for f in journal.glob("*.json"):
            seen.append(json.loads(f.read_text(encoding="utf-8")))
        return real_write_bytes(self, data)

    with mock.patch.object(Path, "write_bytes", spy):
        cw.write("src/app.py", b"def value():\n    return 3\n", preimage=pre)

    assert seen, "target write happened without a journal record"
    assert seen[0]["state"] == "PENDING"


def test_absolute_path_refused_before_any_write(tmp_path):
    ws, journal, cw = _rig(tmp_path)
    pre = (ws / "src" / "app.py").read_bytes()
    target = tmp_path / "outside.txt"

    with pytest.raises(WritebackRefused) as exc:
        cw.write(str(target), b"x", preimage=b"")

    assert exc.value.code == "WRITEBACK_ABSOLUTE_PATH_REFUSED"
    assert (ws / "src" / "app.py").read_bytes() == pre
    assert not target.exists()
    assert list(journal.glob("*.json")) == []


def test_parent_traversal_refused_and_no_escape_file(tmp_path):
    ws, journal, cw = _rig(tmp_path, allowed=("src/app.py", "../escape.txt"))
    escape = tmp_path / "escape.txt"

    with pytest.raises(WritebackRefused) as exc:
        cw.write("../escape.txt", b"x", preimage=b"")

    assert exc.value.code == "WRITEBACK_PARENT_TRAVERSAL_REFUSED"
    assert not escape.exists()
    assert list(journal.glob("*.json")) == []


def test_protected_path_and_tests_prefix_refused(tmp_path):
    ws, journal, cw = _rig(tmp_path, allowed=("src/app.py", "tests/test_app.py", "src/keep.py"),
                           protected=("src/keep.py",))

    with pytest.raises(WritebackRefused) as exc:
        cw.write("tests/test_app.py", b"assert False\n", preimage=(ws / "tests" / "test_app.py").read_bytes())
    assert exc.value.code == "WRITEBACK_PROTECTED_PATH_REFUSED"

    with pytest.raises(WritebackRefused) as exc2:
        cw.write("src/keep.py", b"x", preimage=b"")
    assert exc2.value.code == "WRITEBACK_PROTECTED_PATH_REFUSED"

    assert (ws / "tests" / "test_app.py").read_bytes() == b"assert True\n"
    assert list(journal.glob("*.json")) == []


def test_outside_allowed_paths_refused(tmp_path):
    ws, journal, cw = _rig(tmp_path, allowed=("src/app.py",))
    pre = (ws / "src" / "app.py").read_bytes()

    with pytest.raises(WritebackRefused) as exc:
        cw.write("src/other.py", b"x", preimage=b"")

    assert exc.value.code == "WRITEBACK_NOT_IN_ALLOWED_PATHS"
    assert not (ws / "src" / "other.py").exists()
    assert (ws / "src" / "app.py").read_bytes() == pre


def test_byte_cap_refused_named_and_not_silently_truncated(tmp_path):
    ws, journal, cw = _rig(tmp_path)
    pre = (ws / "src" / "app.py").read_bytes()

    with pytest.raises(WritebackRefused) as exc:
        cw.write("src/app.py", b"a" * (WRITEBACK_BYTE_CAP + 1), preimage=pre)

    assert exc.value.code == "WRITEBACK_BYTE_CAP_REFUSED"
    assert (ws / "src" / "app.py").read_bytes() == pre
    assert list(journal.glob("*.json")) == []


def test_exact_cap_is_allowed(tmp_path):
    ws, journal, cw = _rig(tmp_path)
    pre = (ws / "src" / "app.py").read_bytes()
    exact = b"a" * WRITEBACK_BYTE_CAP

    result = cw.write("src/app.py", exact, preimage=pre)
    assert result["state"] == "SETTLED_KNOWN"
    assert (ws / "src" / "app.py").read_bytes() == exact


def test_preimage_conflict_refused_before_write(tmp_path):
    ws, journal, cw = _rig(tmp_path)
    pre = (ws / "src" / "app.py").read_bytes()

    with pytest.raises(WritebackRefused) as exc:
        cw.write("src/app.py", b"def value():\n    return 9\n", preimage=b"stale")

    assert exc.value.code == "WRITEBACK_PREIMAGE_CONFLICT"
    assert (ws / "src" / "app.py").read_bytes() == pre
    assert list(journal.glob("*.json")) == []


def test_missing_target_refused(tmp_path):
    ws, journal, cw = _rig(tmp_path, allowed=("src/app.py", "src/new.py"))

    with pytest.raises(WritebackRefused) as exc:
        cw.write("src/new.py", b"x", preimage=b"")

    assert exc.value.code == "WRITEBACK_TARGET_MISSING"
    assert not (ws / "src" / "new.py").exists()
    assert list(journal.glob("*.json")) == []
