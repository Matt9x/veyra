"""Runtime-side admission of user-authored content conditions.

The declaration is JSON the user wrote; it is bound to an existing mechanical
criterion and to a file inside the declared scope. It is never inferred from prose.
The frozen Core schema-3 draft has no field for it, so the default path REFUSES the
declaration by name. Only a caller that knows the Core accepts draft schema 4 may
enable it.
"""
import json

import pytest

from zonghe_runtime.desktop.task_drafts import DraftRefused, build_task_draft, draft_digest

BASE = ('修改 `answer.txt`。\n'
        '文件范围：["answer.txt"]\n'
        '验收命令：["python", "-I", "checks.py"]\n'
        '预期退出码：0')

ASSERTION = {
    "assertion_id": "IA-1",
    "criterion_ids": ["CHECK-1"],
    "kind": "forbidden_text",
    "params": {"path": "answer.txt", "pattern": "DRAFT"},
    "description": "the DRAFT marker is gone from answer.txt",
}


def draft_with(assertion=None, *, declarations=None):
    payload = declarations if declarations is not None else [ASSERTION]
    return BASE + "\n内容断言：" + json.dumps(payload)


def test_user_assertion_is_a_sourced_draft_field_and_requires_confirmation(tmp_path):
    result = build_task_draft(task_id="t", workspace=tmp_path, prompt=draft_with(),
                              core_content_assertions=True)
    assert result.needs_confirmation
    assert result.draft["schema_version"] == 4
    field = result.draft["intent_assertions"][0]
    assert field["origin"] == "user"
    assert field["source_text"] == json.dumps([ASSERTION])
    assert field["value"] == ASSERTION
    assert result.presentation()["assertions"] == [ASSERTION]
    assert result.digest == draft_digest(result.draft)


def test_without_the_core_capability_the_condition_is_refused_not_dropped(tmp_path):
    with pytest.raises(DraftRefused) as raised:
        build_task_draft(task_id="t", workspace=tmp_path, prompt=draft_with())
    assert raised.value.code == "DRAFT_CONTENT_ASSERTION_UNSUPPORTED"


def test_the_ordinary_draft_shape_is_unchanged(tmp_path):
    result = build_task_draft(task_id="t", workspace=tmp_path, prompt=BASE)
    assert not result.needs_confirmation
    assert result.draft["schema_version"] == 3
    assert "intent_assertions" not in result.draft
    assert result.presentation()["assertions"] == []


@pytest.mark.parametrize("payload,expected", [
    ([{**ASSERTION, "criterion_ids": ["MISSING"]}], "DRAFT_ASSERTION_CRITERION_UNKNOWN"),
    ([{**ASSERTION, "kind": "required_changed", "params": {"paths": ["answer.txt"]}}],
     "DRAFT_ASSERTION_KIND_UNSUPPORTED"),
    ([{**ASSERTION, "params": {"path": "../outside.txt", "pattern": "DRAFT"}}],
     "DRAFT_PATH_OUTSIDE_WORKSPACE"),
    ([{**ASSERTION, "params": {"path": ".env", "pattern": "DRAFT"}}],
     "DRAFT_PROTECTED_PATH"),
    ([{**ASSERTION, "params": {"path": "answer.txt", "pattern": "DRAFT", "extra": 1}}],
     "DRAFT_ASSERTION_PARAMETERS_INVALID"),
    ([{**ASSERTION, "params": {"path": "answer.txt"}}], "DRAFT_ASSERTION_PARAMETERS_INVALID"),
    ([{**ASSERTION, "surprise": True}], "DRAFT_ASSERTION_INVALID"),
    ([{**ASSERTION, "assertion_id": "bad id"}], "DRAFT_ASSERTION_INVALID"),
    ([ASSERTION, ASSERTION], "DRAFT_ASSERTION_INVALID"),
    ([{**ASSERTION, "kind": "required_module_constant",
       "params": {"path": "answer.txt", "name": "X", "value": "text"}}],
     "DRAFT_ASSERTION_PARAMETERS_INVALID"),
    ("not-a-list", "DRAFT_ASSERTION_INVALID"),
])
def test_unsafe_or_ambiguous_assertions_are_refused(tmp_path, payload, expected):
    with pytest.raises(DraftRefused) as raised:
        build_task_draft(task_id="t", workspace=tmp_path, prompt=draft_with(declarations=payload),
                         core_content_assertions=True)
    assert raised.value.code == expected


def test_assertion_path_must_be_one_the_criterion_actually_examines(tmp_path):
    # The check only names checks.py as evidence; a condition about another file is
    # inside the workspace scope but is not evidence this criterion can answer.
    prompt = ('请修复这个仓库里的缺陷。\n'
              '验收命令：["python", "-I", "checks.py"]\n'
              '预期退出码：0\n'
              '内容断言：' + json.dumps([ASSERTION]))
    with pytest.raises(DraftRefused) as raised:
        build_task_draft(task_id="t", workspace=tmp_path, prompt=prompt,
                         core_content_assertions=True)
    assert raised.value.code == "DRAFT_ASSERTION_PATH_UNBOUND"


def test_assertion_cannot_bind_to_a_human_review_only_task(tmp_path):
    prompt = "请解释这个仓库。\n内容断言：" + json.dumps([ASSERTION])
    with pytest.raises(DraftRefused) as raised:
        build_task_draft(task_id="t", workspace=tmp_path, prompt=prompt,
                         core_content_assertions=True)
    assert raised.value.code == "DRAFT_ASSERTION_CRITERION_UNKNOWN"


def test_assertion_cannot_bind_to_human_review_when_both_exist(tmp_path):
    prompt = BASE + "\n内容断言：" + json.dumps([{**ASSERTION, "criterion_ids": ["HUMAN-REVIEW"]}])
    with pytest.raises(DraftRefused) as raised:
        build_task_draft(task_id="t", workspace=tmp_path, prompt=prompt,
                         core_content_assertions=True)
    assert raised.value.code == "DRAFT_ASSERTION_CRITERION_NOT_MECHANICAL"


def test_two_declaration_lines_are_not_merged(tmp_path):
    prompt = BASE + "\n内容断言：" + json.dumps([ASSERTION]) + "\n内容断言：" + json.dumps([ASSERTION])
    with pytest.raises(DraftRefused) as raised:
        build_task_draft(task_id="t", workspace=tmp_path, prompt=prompt,
                         core_content_assertions=True)
    assert raised.value.code == "DRAFT_MULTIPLE_ASSERTIONS_NEED_CLARIFICATION"


def test_confirmation_digest_changes_with_the_assertion(tmp_path):
    result = build_task_draft(task_id="t", workspace=tmp_path, prompt=draft_with(),
                              core_content_assertions=True)
    original = result.digest
    result.draft["intent_assertions"][0]["value"]["params"]["pattern"] = "OTHER"
    assert original != draft_digest(result.draft)
