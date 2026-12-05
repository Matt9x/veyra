import json

import pytest

from zonghe_runtime.desktop.task_drafts import build_task_draft, draft_digest, DraftRefused


def test_question_keeps_original_intent_without_mechanical_claim(tmp_path):
    prompt = "解释这段研究结果。\n不要修改文件。"
    candidate = build_task_draft(task_id="t", workspace=tmp_path, prompt=prompt)
    assert candidate.draft["user_intent"] == prompt
    assert candidate.draft["request"]["source_text"] == prompt
    assert candidate.draft["verification_plan"] == []
    assert not candidate.needs_confirmation
    assert candidate.draft["success_conditions"][0]["value"]["evidence_method"] == "human_review"


def test_natural_file_and_check_are_visible_candidate_not_authorization(tmp_path):
    prompt = "请修改 `answer.txt` 为新的答案。验收命令：`python -I checks.py`。预期退出码：1。"
    result = build_task_draft(task_id="t", workspace=tmp_path, prompt=prompt)
    assert result.needs_confirmation
    assert result.draft["allowed_paths"][0]["value"] == "answer.txt"
    check = result.draft["verification_plan"][0]["value"]
    assert check["argv"] == ["python", "-I", "checks.py"]
    assert check["expected_exit"] == 1 and check["result_match"] == {}
    assert check["criterion_ids"] == ["CHECK-1"]
    assert {f["value"]["evidence_method"] for f in result.draft["success_conditions"]} == {"run_tests", "human_review"}
    assert "confirmation" not in result.draft and "capabilities" not in result.draft
    assert result.digest == draft_digest(result.draft)


def test_explicit_json_mapping_is_exact_and_can_be_admitted_as_template(tmp_path):
    prompt = '修改答案。\n文件范围：["answer.txt"]\n验收命令：["python", "-I", "checks.py"]\n预期退出码：0'
    result = build_task_draft(task_id="t", workspace=tmp_path, prompt=prompt)
    assert not result.needs_confirmation
    assert result.draft["allowed_paths"][0]["source_text"] == '["answer.txt"]'
    assert result.draft["verification_plan"][0]["source_text"] == '["python", "-I", "checks.py"]'
    assert "answer.txt" in result.draft["success_conditions"][0]["value"]["evidence_paths"]


@pytest.mark.parametrize("prompt", ['文件范围：["../outside.txt"]\n验收命令：["python","check.py"]',
    '文件范围：[".env"]\n验收命令：["python","check.py"]',
    '验收命令：`python test.py && git push`', '验收命令：["python",3]',
    '验收命令：["python","a.py"]\n验收命令：["python","b.py"]'])
def test_ambiguous_or_unsafe_mapping_never_silently_drops_obligations(tmp_path, prompt):
    with pytest.raises(DraftRefused):
        build_task_draft(task_id="t", workspace=tmp_path, prompt=prompt)


def test_draft_digest_binds_original_text_paths_checks_and_semantics(tmp_path):
    result = build_task_draft(task_id="t", workspace=tmp_path, prompt='验收命令：["python","check.py"]')
    original = result.digest
    result.draft["verification_plan"][0]["value"]["expected_exit"] = 1
    assert original != draft_digest(result.draft)
