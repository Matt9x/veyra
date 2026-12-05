"""The proposal cannot replace a user's frozen check or widen its original scope."""

import pytest

from zonghe_runtime.desktop.task_drafts import build_task_draft
from zonghe_runtime.runtime import draft_proposals


CHECK = {"argv": ["python", "-B", "checks.py"], "expected_exit": 0}


@pytest.fixture
def declared_check(tmp_path):
    (tmp_path / "notes.txt").write_text("original target\n", encoding="utf-8")
    (tmp_path / "other.txt").write_text("outside the agreed write scope\n", encoding="utf-8")
    (tmp_path / "checks.py").write_text("print('original check')\n", encoding="utf-8")
    prompt = (
        '只读查看 `checks.py`；修改 `notes.txt`。\n'
        '验收命令：["python","-B","checks.py"]\n'
        '预期退出码：0'
    )
    base = build_task_draft(task_id="write-task", workspace=tmp_path, prompt=prompt).draft
    frozen = draft_proposals.freeze_user_declared_check(base, tmp_path)
    assert frozen is not None
    return base, frozen


def propose(workspace, *, files, checks):
    return draft_proposals.build_proposal(
        task_id="discovery-task",
        created_from_run_id="discovery-task:native",
        files=files,
        checks=checks,
        summary="Use the original check after editing the named file.",
        workspace=workspace,
    )


def test_matching_proposal_keeps_users_check_and_evidence(tmp_path, declared_check):
    base, frozen = declared_check
    proposal = propose(tmp_path, files=["notes.txt"], checks=[CHECK])
    admitted = draft_proposals.apply_proposal_to_draft(
        base, proposal, workspace=tmp_path, frozen_check=frozen,
    )
    assert admitted["verification_plan"] == base["verification_plan"]
    assert admitted["success_conditions"] == base["success_conditions"]
    assert admitted["success_conditions"][0]["value"]["evidence_paths"] == ["notes.txt", "checks.py"]
    assert admitted["must_not_modify"] == base["must_not_modify"]


@pytest.mark.parametrize(
    ("files", "checks", "code"),
    [
        (["notes.txt"], [], "PROPOSAL_USER_CHECK_REQUIRED"),
        (["notes.txt", "other.txt"], [CHECK], "PROPOSAL_CHECK_SCOPE_CHANGED"),
        (["notes.txt"], [dict(CHECK, expected_exit=1)], "PROPOSAL_USER_CHECK_MISMATCH"),
    ],
)
def test_frozen_check_cannot_be_dropped_or_redefined(tmp_path, declared_check, files, checks, code):
    base, frozen = declared_check
    proposal = propose(tmp_path, files=files, checks=checks)
    with pytest.raises(draft_proposals.ProposalRefused, match=code):
        draft_proposals.apply_proposal_to_draft(
            base, proposal, workspace=tmp_path, frozen_check=frozen,
        )


def test_checker_byte_change_is_refused_after_freeze(tmp_path, declared_check):
    base, frozen = declared_check
    proposal = propose(tmp_path, files=["notes.txt"], checks=[CHECK])
    (tmp_path / "checks.py").write_text("print('changed check')\n", encoding="utf-8")
    with pytest.raises(draft_proposals.ProposalRefused, match="PROPOSAL_CHECK_SOURCE_CHANGED"):
        draft_proposals.apply_proposal_to_draft(
            base, proposal, workspace=tmp_path, frozen_check=frozen,
        )
