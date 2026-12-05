"""REAL-MODEL-04: the host may declare read-only resources, never silently widen writes."""
import json

from zonghe_runtime.desktop.task_drafts import build_task_draft, draft_digest


def workspace(tmp_path):
    root = tmp_path / "workspace"
    (root / "slugcase").mkdir(parents=True)
    (root / "tests").mkdir()
    (root / "docs").mkdir()
    (root / "slugcase" / "slug.py").write_text("def slugify(text):\n    return text\n", encoding="utf-8")
    (root / "tests" / "test_slug.py").write_text("def test_slugify():\n    assert True\n", encoding="utf-8")
    (root / "README.md").write_text("# slug\n", encoding="utf-8")
    (root / "docs" / "design.md").write_text("design\n", encoding="utf-8")
    return root


def protected(candidate):
    return [field["value"] for field in candidate.draft.get("must_not_modify", [])]


def test_a_task_that_names_tests_gets_a_confirmed_read_only_test_scope(tmp_path):
    root = workspace(tmp_path)
    prompt = ("仓库里 slugcase.slug.slugify 的行为不符合 tests/test_slug.py。请先阅读 slugcase/slug.py 与测试，"
              "然后只修改 slugcase/slug.py，使测试通过；不要修改测试。\n"
              '文件范围：["slugcase/slug.py"]\n'
              '验收命令：["python","-m","pytest","-q"]\n预期退出码：0')
    result = build_task_draft(task_id="t", workspace=root, prompt=prompt, core_content_assertions=True)
    assert result.draft["schema_version"] == 5
    assert result.needs_confirmation, "a read grant is a scope change and must be confirmed"
    assert protected(result) == ["tests"]
    allowed = [field["value"] for field in result.draft["allowed_paths"]]
    assert allowed[0] == "slugcase/slug.py", "the approved write target stays first"
    assert "tests" in allowed
    # The write scope is unchanged: only the original source file.
    assert [p for p in allowed if p not in protected(result)] == ["slugcase/slug.py"]
    presentation = result.presentation()
    assert presentation["mustNotModify"] == ["tests"]
    assert presentation["writePaths"] == ["slugcase/slug.py"]


def test_explicit_read_paths_are_mapped_and_their_parent_is_listable(tmp_path):
    root = workspace(tmp_path)
    prompt = ('先只读查看 shop/pricing.py、tests/test_slug.py，再修改 slugcase/slug.py。\n'
              '文件范围：["slugcase/slug.py"]\n验收命令：["python","-m","pytest","-q"]\n预期退出码：0')
    (root / "shop").mkdir()
    (root / "shop" / "pricing.py").write_text("price = 1\n", encoding="utf-8")
    result = build_task_draft(task_id="t", workspace=root, prompt=prompt)
    values = protected(result)
    assert "tests/test_slug.py" in values
    assert "tests" in values, "the parent directory is what makes listing tests legal"
    assert "shop/pricing.py" in values
    assert "shop" in values
    assert "slugcase/slug.py" not in values
    assert set(result.presentation()["writePaths"]) == {"slugcase/slug.py"}


def test_a_protected_parent_never_blocks_an_approved_edit_below_it(tmp_path):
    root = workspace(tmp_path)
    prompt = ('只读查看 tests/test_slug.py，然后修改 tests/helper_slug.py。\n'
              '文件范围：["tests/helper_slug.py"]\n验收命令：["python","checks.py"]\n预期退出码：0')
    (root / "tests" / "helper_slug.py").write_text("HELPER = 1\n", encoding="utf-8")
    result = build_task_draft(task_id="t", workspace=root, prompt=prompt)
    assert "tests" not in protected(result), "protecting tests/ would deny the approved edit inside it"
    assert "tests/helper_slug.py" not in protected(result)
    assert "tests/test_slug.py" in protected(result)


def test_a_protected_file_inside_a_writable_directory_is_expressed_without_protecting_the_directory(tmp_path):
    root = workspace(tmp_path)
    prompt = ('先阅读 docs/design.md，然后修改 docs/impl.py。\n'
              '文件范围：["docs/impl.py"]\n验收命令：["python","checks.py"]\n预期退出码：0')
    (root / "docs" / "impl.py").write_text("x = 1\n", encoding="utf-8")
    result = build_task_draft(task_id="t", workspace=root, prompt=prompt)
    assert protected(result) == ["docs/design.md"]
    assert "docs" not in protected(result)


def test_readme_is_protected_only_when_the_prompt_names_it(tmp_path):
    root = workspace(tmp_path)
    prompt = ('先阅读 README.md 和 slugcase/slug.py，再修改 slugcase/slug.py。\n'
              '文件范围：["slugcase/slug.py"]\n验收命令：["python","checks.py"]\n预期退出码：0')
    result = build_task_draft(task_id="t", workspace=root, prompt=prompt)
    assert "README.md" in protected(result)
    assert "tests" not in protected(result), "the prompt does not mention tests"


def test_a_pure_explanation_task_keeps_its_original_scope(tmp_path):
    root = workspace(tmp_path)
    prompt = "请只读分析这个仓库，不要修改任何文件。"
    result = build_task_draft(task_id="t", workspace=root, prompt=prompt)
    assert result.draft["schema_version"] == 3
    assert "must_not_modify" not in result.draft
    assert [field["value"] for field in result.draft["allowed_paths"]] == ["."]
    assert not result.needs_confirmation


def test_a_write_task_gets_a_confirmed_navigation_read_scope_not_a_write_scope(tmp_path):
    root = workspace(tmp_path)
    prompt = '修改 slugcase/slug.py。\n文件范围：["slugcase/slug.py"]\n验收命令：["python","checks.py"]\n预期退出码：0'
    result = build_task_draft(task_id="t", workspace=root, prompt=prompt)
    assert result.draft["schema_version"] == 3
    assert "must_not_modify" not in result.draft
    # The source parent is readable for navigation through the review criterion's
    # evidence paths; it is not an allowed path, so no new file can be created there.
    criteria = {field["value"]["criterion_id"]: field["value"] for field in result.draft["success_conditions"]}
    assert criteria["HUMAN-REVIEW"]["evidence_paths"] == ["slugcase"]
    assert "slugcase" not in [field["value"] for field in result.draft["allowed_paths"]]
    assert result.needs_confirmation


def test_unsafe_or_missing_read_declarations_are_not_silently_granted(tmp_path):
    root = workspace(tmp_path)
    prompt = ('先只读查看 ../outside.py、.env、tests/missing.py，再修改 slugcase/slug.py。\n'
              '文件范围：["slugcase/slug.py"]\n验收命令：["python","checks.py"]\n预期退出码：0')
    (tmp_path / "outside.py").write_text("outside\n", encoding="utf-8")
    (root / ".env").write_text("TOKEN=secret\n", encoding="utf-8")
    result = build_task_draft(task_id="t", workspace=root, prompt=prompt)
    values = protected(result)
    assert "outside.py" not in values
    assert ".env" not in values
    assert "tests/missing.py" not in values
    # The prompt names a test file, so the conventional test root is still mapped;
    # what must not happen is a grant for the escaping, secret or missing paths.
    assert values == ["tests"]


def test_the_digest_binds_the_protected_range(tmp_path):
    root = workspace(tmp_path)
    prompt = ('先阅读测试，再修改 slugcase/slug.py。\n文件范围：["slugcase/slug.py"]\n'
              '验收命令：["python","-m","pytest","-q"]\n预期退出码：0')
    result = build_task_draft(task_id="t", workspace=root, prompt=prompt)
    original = result.digest
    result.draft["must_not_modify"] = []
    assert draft_digest(result.draft) != original
    result.draft["must_not_modify"] = [dict(value="tests", origin="user", source_text="tests")]
    assert draft_digest(result.draft) != original


def test_the_source_parent_is_read_only_navigation_not_a_write_scope(tmp_path):
    root = workspace(tmp_path)
    prompt = ('先阅读测试，再修改 slugcase/slug.py。\n文件范围：["slugcase/slug.py"]\n'
              '验收命令：["python","-m","pytest","-q"]\n预期退出码：0')
    result = build_task_draft(task_id="t", workspace=root, prompt=prompt)
    criteria = {field["value"]["criterion_id"]: field["value"] for field in result.draft["success_conditions"]}
    assert criteria["HUMAN-REVIEW"]["evidence_paths"] == ["slugcase"]
    assert "slugcase" not in [field["value"] for field in result.draft["allowed_paths"]]
    assert protected(result) == ["tests"]
    presentation = result.presentation()
    assert presentation["readOnlyPaths"] == ["tests", "slugcase"]
    assert presentation["writePaths"] == ["slugcase/slug.py"]


def test_schema5_carries_core_default_shape_and_honest_provenance(tmp_path):
    root = workspace(tmp_path)
    prompt = ('先阅读测试，再修改 slugcase/slug.py。\n文件范围：["slugcase/slug.py"]\n'
              '验收命令：["python","-m","pytest","-q"]\n预期退出码：0')
    result = build_task_draft(task_id="t", workspace=root, prompt=prompt)
    # Core's model_dump includes the empty assertion list; the confirmation digest
    # is computed over that exact shape, so the Runtime must carry it too.
    assert result.draft["intent_assertions"] == []
    fields = {field["value"]: field for field in result.draft["allowed_paths"]}
    assert fields["slugcase/slug.py"]["origin"] == "user"
    assert fields["tests"]["origin"] == "trusted_template"
    assert "test root" in fields["tests"]["source_text"]


def test_the_draft_carries_no_capability_or_confirmation(tmp_path):
    root = workspace(tmp_path)
    prompt = ('先阅读测试，再修改 slugcase/slug.py。\n文件范围：["slugcase/slug.py"]\n'
              '验收命令：["python","-m","pytest","-q"]\n预期退出码：0')
    result = build_task_draft(task_id="t", workspace=root, prompt=prompt)
    assert "capabilities" not in result.draft
    assert "confirmation" not in result.draft
    assert json.dumps(result.draft)  # the draft stays JSON-serialisable for the host record
