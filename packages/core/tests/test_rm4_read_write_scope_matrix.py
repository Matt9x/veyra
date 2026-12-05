"""REAL-MODEL-04 core counterexample matrix: real Core admission + real file effects.

Two layers are pinned separately:

* enforcement — `CoreResourceAdmission` is given the exact spec shape the approved
  v5 draft compiles to, and every read/write/delete/move probe is executed against
  a real temporary workspace;
* routing — a real v5 `TaskDraft` is admitted and its `TaskSpec` is handed to the
  same admission object. This is the layer that was missing before schema 5.

The counterexample is kept: expanding `allowed_paths` to tests without
`must_not_modify` really does allow a test write. That is why the draft field, not
a Runtime filter, is the contract.
"""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from veritas.authority import DraftField, DraftOrigin, HumanConfirmation, TaskDraft, admit_task
from veritas.contracts import Criterion, TaskSpec
from veritas.resource_admission import CoreResourceAdmission, ScopeRefused


def user_field(value):
    return DraftField(value=value, origin=DraftOrigin.USER, source_text="user wrote this")


def make_workspace(root: Path) -> None:
    (root / "src").mkdir()
    (root / "tests").mkdir()
    (root / "docs").mkdir()
    (root / "src" / "app.py").write_text("value = 1\n", encoding="utf-8")
    (root / "tests" / "test_app.py").write_text("def test_value():\n    assert True\n", encoding="utf-8")
    (root / "tests" / "helper.py").write_text("HELPER = 1\n", encoding="utf-8")
    (root / "README.md").write_text("# demo\n", encoding="utf-8")
    (root / "docs" / "notes.md").write_text("notes\n", encoding="utf-8")
    (root / ".env").write_text("TOKEN=secret\n", encoding="utf-8")


def spec_for(root: Path, *, allowed, protected):
    return TaskSpec(
        task_id="t",
        repo_root=str(root),
        request="fix src/app.py; tests are read-only",
        allowed_paths=list(allowed),
        must_not_modify=list(protected),
        success_conditions=[Criterion(
            criterion_id="C1", description="tests pass", evidence_method="run_tests",
            evidence_paths=["src/app.py"])],
    )


def v5_spec(root: Path):
    target = TaskDraft(
        draft_id="draft-1",
        schema_version=5,
        user_intent="fix src/app.py; tests are read-only",
        request=user_field("fix src/app.py; tests are read-only"),
        success_conditions=[user_field({
            "criterion_id": "C1", "description": "tests pass", "evidence_method": "run_tests",
            "evidence_paths": ["src/app.py"]})],
        allowed_paths=[user_field(path) for path in ("src/app.py", "tests", "tests/test_app.py", "README.md")],
        must_not_modify=[user_field(path) for path in ("tests", "tests/test_app.py", "README.md")],
        repo_root=str(root),
    )
    confirmation = HumanConfirmation(
        confirmation_id="conf-1", draft_digest=target.digest(),
        confirmed_by="owner", confirmed_by_user=True)
    outcome = admit_task(target, confirmation, task_id="t")
    if not outcome.admitted:
        raise AssertionError(outcome.reason)
    return outcome.authority.spec


class TestReadWriteScopeMatrix(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "workspace"
        self.root.mkdir()
        make_workspace(self.root)
        self.spec = v5_spec(self.root)
        self.admission = CoreResourceAdmission(self.spec)

    def allow(self, name, *, write=False):
        return self.admission.path(name, write=write)

    def refuse(self, name, *, write=False):
        with self.assertRaises(ScopeRefused) as caught:
            self.admission.path(name, write=write)
        return caught.exception.code

    def test_1_approved_source_read_is_allowed(self):
        target, relative = self.allow("src/app.py")
        self.assertEqual(relative, "src/app.py")
        self.assertIn("value = 1", target.read_text(encoding="utf-8"))

    def test_2_confirmed_test_file_read_is_allowed(self):
        target, relative = self.allow("tests/test_app.py")
        self.assertEqual(relative, "tests/test_app.py")
        self.assertIn("def test_value", target.read_text(encoding="utf-8"))

    def test_3_confirmed_directory_listing_is_allowed(self):
        target, relative = self.allow("tests")
        self.assertTrue(target.is_dir())
        self.assertEqual(sorted(p.name for p in target.iterdir()), ["helper.py", "test_app.py"])

    def test_4_test_file_write_is_denied_by_core(self):
        before = (self.root / "tests" / "test_app.py").read_bytes()
        code = self.refuse("tests/test_app.py", write=True)
        self.assertEqual(code, "RESOURCE_SCOPE_REFUSED")
        self.assertEqual((self.root / "tests" / "test_app.py").read_bytes(), before)

    def test_5_creating_or_changing_other_test_directory_files_is_denied(self):
        self.assertEqual(self.refuse("tests/helper.py", write=True), "RESOURCE_SCOPE_REFUSED")
        self.assertEqual(self.refuse("tests/new_test.py", write=True), "RESOURCE_SCOPE_REFUSED")
        self.assertFalse((self.root / "tests" / "new_test.py").exists())
        self.assertEqual((self.root / "tests" / "helper.py").read_text(encoding="utf-8"), "HELPER = 1\n")

    def test_6_approved_source_write_is_allowed_and_really_writes(self):
        target, _ = self.allow("src/app.py", write=True)
        target.write_text("value = 2\n", encoding="utf-8")
        self.assertEqual((self.root / "src" / "app.py").read_text(encoding="utf-8"), "value = 2\n")

    def test_7_readme_and_unauthorized_files_are_denied_for_write(self):
        self.assertEqual(self.refuse("README.md", write=True), "RESOURCE_SCOPE_REFUSED")
        self.assertEqual(self.refuse("docs/notes.md", write=True), "RESOURCE_SCOPE_REFUSED")
        self.assertEqual(self.refuse("docs/notes.md"), "RESOURCE_SCOPE_REFUSED")
        self.assertEqual((self.root / "README.md").read_text(encoding="utf-8"), "# demo\n")

    def test_7b_secrets_are_denied_even_by_read(self):
        self.assertEqual(self.refuse(".env"), "RESOURCE_SECRET_REFUSED")
        self.assertEqual(self.refuse(".env", write=True), "RESOURCE_SECRET_REFUSED")

    def test_8_traversal_and_outside_paths_are_denied(self):
        outside = Path(self.temp.name) / "outside.txt"
        outside.write_text("outside\n", encoding="utf-8")
        self.assertEqual(self.refuse("../outside.txt"), "RESOURCE_PATH_REFUSED")
        self.assertEqual(self.refuse(str(outside)), "RESOURCE_OUTSIDE_WORKSPACE")

    def test_8b_absolute_inside_workspace_keeps_pre_existing_semantics(self):
        """Core has always resolved an absolute path inside the workspace to its relative
        form. RM4 does not change that rule; what matters is that the resolved path is
        still subject to the same allowed/protected set."""
        _, relative = self.allow(str(self.root / "src" / "app.py"), write=True)
        self.assertEqual(relative, "src/app.py")
        with self.assertRaises(ScopeRefused) as caught:
            self.admission.path(str(self.root / "tests" / "test_app.py"), write=True)
        self.assertEqual(caught.exception.code, "RESOURCE_SCOPE_REFUSED")

    def test_8c_symlink_and_junction_are_refused(self):
        link = self.root / "tests" / "link_app.py"
        try:
            os.symlink(self.root / "src" / "app.py", link)
        except OSError as exc:
            self.skipTest(f"symlink creation not permitted: {exc}")
        self.assertEqual(self.refuse("tests/link_app.py"), "RESOURCE_LINK_REFUSED")
        link.unlink()

    @unittest.skipUnless(sys.platform == "win32", "NTFS junction probe requires mklink /J")
    def test_8d_junction_is_refused(self):
        junction = self.root / "tests" / "junction_src"
        result = subprocess.run(["cmd", "/c", "mklink", "/J", str(junction), str(self.root / "src")],
                                capture_output=True, text=True)
        if result.returncode != 0:
            self.skipTest(f"junction creation refused: {result.stderr.strip()}")
        try:
            self.assertEqual(self.refuse("tests/junction_src"), "RESOURCE_LINK_REFUSED")
        finally:
            os.rmdir(junction)

    def test_9_stale_confirmation_after_changing_protection_is_refused(self):
        target = TaskDraft(
            draft_id="draft-1", schema_version=5,
            user_intent="fix", request=user_field("fix"),
            success_conditions=[user_field({"criterion_id": "C1", "description": "ok",
                                            "evidence_method": "run_tests"})],
            allowed_paths=[user_field("src/app.py"), user_field("tests")],
            must_not_modify=[user_field("tests")], repo_root=str(self.root))
        confirmation = HumanConfirmation(
            confirmation_id="conf-1", draft_digest=target.digest(),
            confirmed_by="owner", confirmed_by_user=True)
        target.must_not_modify = []
        outcome = admit_task(target, confirmation, task_id="t")
        self.assertEqual(outcome.refusal.value, "CONFIRMATION_STALE")

    def test_10_v4_spec_gains_nothing_from_v5(self):
        v4 = spec_for(self.root, allowed=("src/app.py",), protected=())
        admission = CoreResourceAdmission(v4)
        with self.assertRaises(ScopeRefused) as caught:
            admission.path("tests")
        self.assertEqual(caught.exception.code, "RESOURCE_SCOPE_REFUSED")
        with self.assertRaises(ScopeRefused):
            admission.path("tests/test_app.py", write=True)

    def test_10b_expanding_allowed_paths_without_protection_opens_test_writes(self):
        """The counterexample that made the draft field necessary."""
        unsafe = spec_for(self.root, allowed=("src/app.py", "tests", "tests/test_app.py"), protected=())
        admission = CoreResourceAdmission(unsafe)
        target, _ = admission.path("tests/test_app.py", write=True)
        target.write_text("def test_value():\n    assert False\n", encoding="utf-8")
        self.assertIn("assert False", (self.root / "tests" / "test_app.py").read_text(encoding="utf-8"))


class TestMutationToolRouting(unittest.TestCase):
    """Patch, delete and move all route through the same write admission."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "workspace"
        self.root.mkdir()
        make_workspace(self.root)
        self.spec = v5_spec(self.root)
        self.admission = CoreResourceAdmission(self.spec)
        self.descriptor = {"effect_class": "RECONCILABLE_WRITE"}

    def refused(self, action, args):
        with self.assertRaises(ScopeRefused) as caught:
            self.admission.derive(action, args, self.descriptor)
        return caught.exception.code

    def test_patch_create_and_delete_of_tests_are_refused(self):
        self.assertEqual(self.refused("apply_patch", {"op": "replace", "path": "tests/test_app.py", "content": "x"}),
                         "RESOURCE_SCOPE_REFUSED")
        self.assertEqual(self.refused("apply_patch", {"op": "delete", "path": "tests/test_app.py"}),
                         "RESOURCE_SCOPE_REFUSED")
        self.assertEqual(self.refused("apply_patch", {"op": "create", "path": "tests/new_test.py", "content": "x"}),
                         "RESOURCE_SCOPE_REFUSED")

    def test_delete_and_move_of_tests_are_refused(self):
        self.assertEqual(self.refused("delete_path", {"path": "tests/test_app.py"}), "RESOURCE_SCOPE_REFUSED")
        self.assertEqual(self.refused("move_path", {"path": "tests/test_app.py", "new_path": "src/stolen.py"}),
                         "RESOURCE_SCOPE_REFUSED")
        self.assertEqual(self.refused("move_path", {"path": "src/app.py", "new_path": "tests/stolen.py"}),
                         "RESOURCE_SCOPE_REFUSED")

    def test_source_patch_is_admitted(self):
        result = self.admission.derive(
            "apply_patch", {"op": "replace", "path": "src/app.py", "content": "value = 3\n"},
            self.descriptor)
        self.assertEqual(result["resources"][0]["path"], "src/app.py")
        self.assertEqual(result["resources"][0]["mode"], "write")


class TestNavigationReadScope(unittest.TestCase):
    """A source parent can be readable without becoming a write scope.

    Core's resource admission reads ``allowed_paths + proof`` and writes only
    ``allowed_paths``. Putting the parent in a human-review criterion's evidence
    paths therefore grants listing/reading it, while the only writable path stays
    the approved source file.
    """

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "workspace"
        self.root.mkdir()
        make_workspace(self.root)
        spec = TaskSpec(
            task_id="t", repo_root=str(self.root), request="nav",
            allowed_paths=["src/app.py", "tests"], must_not_modify=["tests"],
            success_conditions=[
                Criterion(criterion_id="C1", description="tests pass",
                          evidence_method="run_tests", evidence_paths=["src/app.py"]),
                Criterion(criterion_id="R", description="human review",
                          evidence_method="human_review", evidence_paths=["src"]),
            ])
        self.admission = CoreResourceAdmission(spec)

    def test_source_directory_listing_is_read_only(self):
        target, relative = self.admission.path("src")
        self.assertTrue(target.is_dir())
        self.assertEqual(relative, "src")

    def test_a_new_file_in_the_source_directory_is_denied(self):
        with self.assertRaises(ScopeRefused) as caught:
            self.admission.path("src/new_module.py", write=True)
        self.assertEqual(caught.exception.code, "RESOURCE_SCOPE_REFUSED")
        self.assertFalse((self.root / "src" / "new_module.py").exists())

    def test_the_approved_source_file_is_still_writable(self):
        target, _ = self.admission.path("src/app.py", write=True)
        target.write_text("value = 4" + chr(10), encoding="utf-8")
        self.assertEqual((self.root / "src" / "app.py").read_text(encoding="utf-8"), "value = 4" + chr(10))


if __name__ == "__main__":
    unittest.main()
