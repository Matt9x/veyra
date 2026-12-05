"""G02.4 regression: the formal proposal import must not widen the user's protection.

The base write draft carries the user's own read-only declaration as
``must_not_modify`` (origin="user"). The Host's import path used to call
``apply_proposal_to_draft(..., protected=())``, which replaced that list with an
empty one -- the confirmed draft then had no protection and a proposal naming the
protected file was accepted. These cases fail on the old behaviour and pass with
the base protection preserved and merged.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from zonghe_runtime.desktop.task_drafts import build_task_draft
from zonghe_runtime.runtime import draft_proposals as dp

PROMPT = "只读查看 notes.md；修改 `app.py`，把输出改成 2。"


def _workspace(tmp_path: Path) -> Path:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    (workspace / "notes.md").write_text("# notes\nkeep me\n", encoding="utf-8")
    (workspace / "app.py").write_text("print('v1')\n", encoding="utf-8")
    return workspace


def _base(workspace: Path, prompt: str = PROMPT):
    return build_task_draft(task_id="T-BASE", workspace=workspace, prompt=prompt).draft


def _proposal(workspace: Path, files):
    return dp.build_proposal(task_id="T-W", created_from_run_id="T-BASE:r1",
                             files=files, checks=[], summary="edit app", workspace=workspace)


def test_import_keeps_the_users_protection_and_its_source(tmp_path):
    workspace = _workspace(tmp_path)
    base = _base(workspace)
    assert [f["value"] for f in base["must_not_modify"]] == ["notes.md"]
    assert base["must_not_modify"][0]["origin"] == "user"
    draft = dp.apply_proposal_to_draft(base, _proposal(workspace, ["app.py"]),
                                       workspace=workspace, protected=())
    assert [f["value"] for f in draft["must_not_modify"]] == ["notes.md"], (
        "the user's read-only declaration survives the import")
    assert draft["must_not_modify"][0]["origin"] == "user", (
        "provenance is preserved: the constraint is the user's, not a Host template")
    allowed = {f["value"]: f for f in draft["allowed_paths"]}
    assert set(allowed) == {"app.py", "notes.md"}, (
        "Core requires protected paths inside allowed_paths; the read-only entry stays")
    assert allowed["notes.md"]["origin"] == "user"


def test_import_refuses_a_proposal_that_touches_the_protected_file(tmp_path):
    workspace = _workspace(tmp_path)
    base = _base(workspace)
    with pytest.raises(dp.ProposalRefused) as refused:
        dp.apply_proposal_to_draft(base, _proposal(workspace, ["notes.md"]),
                                   workspace=workspace, protected=())
    assert refused.value.code == "PROPOSAL_PATH_PROTECTED"


def test_explicit_protected_paths_merge_with_the_base_protection(tmp_path):
    workspace = _workspace(tmp_path)
    base = _base(workspace)
    draft = dp.apply_proposal_to_draft(base, _proposal(workspace, ["app.py"]),
                                       workspace=workspace, protected=("README.md",))
    assert [f["value"] for f in draft["must_not_modify"]] == ["notes.md", "README.md"]
