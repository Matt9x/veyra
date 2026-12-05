"""G04/G02 boundary: the PERSISTED rewind classifier must read the Host's draft keys.

`host.draft` is the TaskDraftCandidate draft (snake_case: ``must_not_modify``), but
the classifier used to look only at ``mustNotModify`` -- so a cold process re-derived
the admitted write scope with an EMPTY protection set. This case fails on the old
read and passes with the tolerant key lookup; the legacy camelCase shape must keep
working too.
"""
from __future__ import annotations

from pathlib import Path

from zonghe_runtime.desktop import backend as be
from zonghe_runtime.desktop.task_drafts import draft_digest


class _StubSelf:
    _guard_start_record = staticmethod(be.NativeDesktopBackend._guard_start_record)
    _facade = None


def _record(workspace: Path, *, key: str):
    draft = {
        "draft_id": "desktop-protect",
        "schema_version": 5,
        "user_intent": "只读查看 notes.md；修改 `app.py`",
        "allowed_paths": [
            {"value": "app.py", "origin": "user", "source_text": "prompt"},
            {"value": "notes.md", "origin": "user", "source_text": "只读查看"},
        ],
        key: [{"value": "notes.md", "origin": "user", "source_text": "只读查看"}],
        "verification_plan": [],
        "repo_root": str(workspace),
        "supersedes_revision": None,
    }
    record = {
        "task_id": "desktop-protect",
        "needs_confirmation": True,
        "payload": {"workspacePath": str(workspace)},
        "host": {"draft": draft, "draft_confirmation_required": True,
                 "confirmation": {"confirmed_by_user": True,
                                  "draft_digest": draft_digest(draft)}},
    }
    return record


def test_persisted_classifier_reads_snake_case_protection(tmp_path):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    (workspace / "notes.md").write_text("keep\n", encoding="utf-8")
    (workspace / "app.py").write_text("print(2)\n", encoding="utf-8")
    classify, mode = be.NativeDesktopBackend._rewind_path_classifier(
        _StubSelf(), _record(workspace, key="must_not_modify"))
    assert mode == "PERSISTED", mode
    assert classify("notes.md") == "MUST_NOT_MODIFY", (
        "the user's protection must survive a cold-process re-adjudication")
    assert classify("app.py") is None, "the admitted write target stays writable"


def test_persisted_classifier_keeps_the_legacy_camel_case_shape(tmp_path):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    (workspace / "notes.md").write_text("keep\n", encoding="utf-8")
    classify, mode = be.NativeDesktopBackend._rewind_path_classifier(
        _StubSelf(), _record(workspace, key="mustNotModify"))
    assert mode == "PERSISTED", mode
    assert classify("notes.md") == "MUST_NOT_MODIFY"
