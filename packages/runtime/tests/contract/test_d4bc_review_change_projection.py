"""D4b/c -- settled before/after/current review projection and display-time version binding.

The data plane renders only facts that were already settled: the edit journal's recorded
before/after hashes, the disk's current hash, its disposition, and a bounded line-level diff.
Accepting a review is bound to the file versions the user actually saw: the presentation
captures them, and both accept gates recompute them. A changed file refuses
(`REVIEW_SOURCE_VERSION_CHANGED`); a conflict/missing disposition refuses
(`REVIEW_SOURCE_VERSION_CONFLICT`). Approval authority is untouched: this surface grants
nothing and Core still decides the review.
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))


def _workspace():
    root = Path(tempfile.mkdtemp())
    return root, root / "workspace"


class _JournalFixture(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(self.root, ignore_errors=True))
        self.workspace = self.root / "workspace"
        self.workspace.mkdir()
        self.target = self.workspace / "app.py"
        self.target.write_text("one\ntwo\n", encoding="utf-8")
        from zonghe_runtime.runtime.edit_journal import EditJournal

        self.journal_path = self.root / "journal.json"
        self.journal = EditJournal(self.journal_path)
        self.journal.capture_before(self.workspace, ["app.py"], "apply_patch")
        self.target.write_text("one\nTWO\nthree\n", encoding="utf-8")
        self.journal.mark_applied(self.workspace, ["app.py"])

    def _projection(self):
        from zonghe_runtime.runtime.diff_overlay import review_change_projection

        return review_change_projection(self.workspace, self.journal)


class TestTheSettledProjection(_JournalFixture):
    def test_an_applied_edit_carries_before_after_current_and_a_line_diff(self):
        projection = self._projection()
        self.assertEqual(projection["entryCount"], 1)
        entry = projection["files"][0]
        self.assertEqual(entry["path"], "app.py")
        self.assertEqual(entry["disposition"], "applied")
        self.assertTrue(entry["changed"])
        self.assertEqual(entry["currentSha"], entry["afterSha"])
        self.assertNotEqual(entry["beforeSha"], entry["afterSha"])
        self.assertIn("-two", entry["unifiedDiff"])
        self.assertIn("+TWO", entry["unifiedDiff"])
        self.assertIn("+three", entry["unifiedDiff"])
        self.assertFalse(projection["truncated"])
        self.assertEqual(projection["conflictPaths"], [])

    def test_a_file_changed_after_settlement_is_a_conflict(self):
        self.target.write_text("someone else wrote this\n", encoding="utf-8")
        projection = self._projection()
        entry = projection["files"][0]
        self.assertEqual(entry["disposition"], "conflict")
        self.assertFalse(entry["changed"])
        self.assertEqual(projection["conflictPaths"], ["app.py"])

    def test_a_missing_settled_file_is_reported_missing(self):
        self.target.unlink()
        projection = self._projection()
        self.assertEqual(projection["files"][0]["disposition"], "missing")
        self.assertEqual(projection["missingPaths"], ["app.py"])

    def test_the_projection_is_bounded(self):
        from zonghe_runtime.runtime.diff_overlay import review_change_projection

        for name in ("a.txt", "b.txt", "c.txt"):
            (self.workspace / name).write_text("x\n" * 200, encoding="utf-8")
            self.journal.capture_before(self.workspace, [name], "apply_patch")
            (self.workspace / name).write_text("y\n" * 200, encoding="utf-8")
            self.journal.mark_applied(self.workspace, [name])
        projection = review_change_projection(self.workspace, self.journal,
                                              max_entries=2, max_diff_chars=64)
        self.assertTrue(projection["truncated"])
        self.assertLessEqual(len(projection["files"]), 2)
        self.assertTrue(all(len(f["unifiedDiff"]) <= 64 for f in projection["files"]))


class TestTheNativeJournalProjection(unittest.TestCase):
    """The desktop composition writes the NATIVE envelope; its projection must be real."""

    def setUp(self):
        import hashlib
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(self.root, ignore_errors=True))
        self.workspace = self.root / "workspace"
        self.workspace.mkdir()
        from zonghe_runtime.runtime.native_edit_journal import NativeEditJournal
        from zonghe_runtime.runtime.native_paths import NativePathPolicy

        policy = lambda: NativePathPolicy(self.workspace, read_scopes=(".",), write_scopes=(".",))
        self.journal = NativeEditJournal(self.root / "private/journal.json", policy=policy,
                                         task_id="t", run_id="r")
        self.target = self.workspace / "a.txt"
        self.target.write_text("one" + chr(10) + "two" + chr(10), encoding="utf-8")
        self.journal.capture_before(self.workspace, ["a.txt"], "apply_patch")
        self.target.write_text("one" + chr(10) + "TWO" + chr(10), encoding="utf-8")
        self.journal.mark_applied(self.workspace, ["a.txt"],
                                  expected_after={"a.txt": {
                                      "sha": hashlib.sha256(self.target.read_bytes()).hexdigest(),
                                      "exists": True}})

    def test_the_native_journal_projects_before_after_current_and_the_diff(self):
        state = self.journal.review_state()
        self.assertIn("a.txt", state["versions"])
        self.assertEqual(state["conflictPaths"], [])
        projection = self.journal.review_change_projection()
        entry = projection["files"][0]
        self.assertEqual(entry["disposition"], "applied")
        self.assertTrue(entry["changed"])
        self.assertEqual(entry["currentSha"], entry["afterSha"])
        self.assertIn("-two", entry["unifiedDiff"])
        self.assertIn("+TWO", entry["unifiedDiff"])
        self.assertFalse(projection["truncated"])

    def test_an_external_change_is_a_conflict_and_a_deletion_is_missing(self):
        self.target.write_text("external" + chr(10), encoding="utf-8")
        state = self.journal.review_state()
        self.assertEqual(state["conflictPaths"], ["a.txt"])
        self.assertEqual(self.journal.review_change_projection()["files"][0]["disposition"], "conflict")
        self.target.unlink()
        state = self.journal.review_state()
        self.assertEqual(state["missingPaths"], ["a.txt"])
        self.assertEqual(self.journal.review_change_projection()["files"][0]["disposition"], "missing")

    def test_the_entry_count_is_scoped_too(self):
        other = self.workspace / "b.txt"
        other.write_text("x" + chr(10), encoding="utf-8")
        self.journal.capture_before(self.workspace, ["b.txt"], "apply_patch")
        other.write_text("y" + chr(10), encoding="utf-8")
        self.journal.mark_applied(self.workspace, ["b.txt"])
        projection = self.journal.review_change_projection({"a.txt"})
        self.assertEqual(projection["entryCount"], 1)

    def test_paths_scope_the_projection(self):
        other = self.workspace / "b.txt"
        other.write_text("x" + chr(10), encoding="utf-8")
        self.journal.capture_before(self.workspace, ["b.txt"], "apply_patch")
        other.write_text("y" + chr(10), encoding="utf-8")
        self.journal.mark_applied(self.workspace, ["b.txt"])
        projection = self.journal.review_change_projection({"a.txt"})
        self.assertEqual([entry["path"] for entry in projection["files"]], ["a.txt"])


class TestTheFacadeProjection(_JournalFixture):
    def _facade(self):
        from zonghe_runtime.desktop.facade import IntegratedDesktopFacade

        facade = IntegratedDesktopFacade(core_root=REPO_ROOT.parent / "core",
                                         edit_journal_path=self.journal_path,
                                         enable_edit_journal=True)
        facade._session = SimpleNamespace(workspace=self.workspace)
        return facade

    def test_the_facade_returns_the_versions_and_the_projection(self):
        facade = self._facade()
        versions = facade.review_source_state()["versions"]
        self.assertEqual(set(versions), {"app.py"})
        projection = facade.review_change_projection()
        self.assertEqual(projection["files"][0]["disposition"], "applied")

    def test_the_live_session_journal_is_preferred_over_the_mirror_file(self):
        """The desktop writes the NATIVE envelope; reading it with the mirror would fail.

        With a live session journal present, the mirror path is never touched -- proven by
        putting a native-style envelope (not the mirror's JSON list) at that path.
        """
        self.journal_path.write_text('{"body":{},"sha256":"not-a-mirror-list"}', encoding="utf-8")
        from zonghe_runtime.desktop.facade import IntegratedDesktopFacade

        facade = IntegratedDesktopFacade(core_root=REPO_ROOT.parent / "core",
                                         edit_journal_path=self.journal_path,
                                         enable_edit_journal=True)
        calls = []

        def state(paths=None):
            calls.append("state")
            return {"versions": {"live.py": "abc"}, "conflictPaths": [], "missingPaths": []}

        def projection(paths=None):
            calls.append("projection")
            return {"files": [{"path": "live.py"}], "truncated": False, "entryCount": 1,
                    "conflictPaths": [], "missingPaths": []}

        live = SimpleNamespace(review_state=state, review_change_projection=projection)
        facade._session = SimpleNamespace(workspace=self.workspace, edit_journal=live)
        self.assertEqual(facade.review_source_state()["versions"], {"live.py": "abc"})
        self.assertEqual(facade.review_change_projection()["files"][0]["path"], "live.py")
        self.assertEqual(calls, ["state", "projection"])

    def test_no_journal_is_a_typed_refusal(self):
        from zonghe_runtime.desktop.facade import IntegratedDesktopFacade

        facade = IntegratedDesktopFacade(core_root=REPO_ROOT.parent / "core")
        facade._session = SimpleNamespace(workspace=self.workspace)
        with self.assertRaises(Exception) as caught:
            facade.review_source_state()
        self.assertIn("EDIT_JOURNAL_UNAVAILABLE", str(caught.exception))


class TestTheAcceptBoundToShownVersions(_JournalFixture):
    def _backend(self):
        from zonghe_runtime.desktop.backend import NativeBackendConfig, NativeDesktopBackend
        from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds

        config = NativeBackendConfig(
            core_root=REPO_ROOT.parent / "core", runtime_root=REPO_ROOT,
            state_root=self.root / "state", workspace_allowlist=(self.workspace,),
            provider_service=SimpleNamespace(catalogue=lambda: []),
            task_budget=ResourceBounds(requests=5, tool_calls=5, tokens=1000,
                                       output_bytes=100000, wall_seconds=600),
            model_request_bounds=ResourceBounds(requests=1, tool_calls=0, tokens=50,
                                                output_bytes=4096, wall_seconds=30),
            tool_call_bounds=ResourceBounds(requests=0, tool_calls=1, tokens=0,
                                            output_bytes=65536, wall_seconds=30))
        return NativeDesktopBackend(config)

    def _wired(self, versions, projection):
        backend = self._backend()
        backend._facade = SimpleNamespace(
            review_source_state=lambda paths=None: dict(
                versions=dict(versions), conflictPaths=list(projection.get("conflictPaths", [])),
                missingPaths=list(projection.get("missingPaths", []))),
            review_change_projection=lambda paths=None: dict(projection))
        backend._facade_task = "task-x"
        backend._snapshot["activeSessionId"] = "task-x"
        return backend

    def _membership(self, versions):
        return dict(sessionId="task-x", fileVersions=dict(versions),
                    requiresFileVersions=True, fileVersionPaths=list(versions),
                    reviewId="review-x", projectionId="projection-x")

    def test_unchanged_versions_pass(self):
        backend = self._wired({"app.py": "abc"}, {"files": [], "conflictPaths": [], "missingPaths": []})
        backend._assert_review_sources_current(self._membership({"app.py": "abc"}))

    def test_a_changed_file_refuses_the_accept(self):
        from zonghe_runtime.desktop.backend import ServiceError

        backend = self._wired({"app.py": "changed"}, {"files": [], "conflictPaths": [], "missingPaths": []})
        with self.assertRaises(ServiceError) as caught:
            backend._assert_review_sources_current(self._membership({"app.py": "shown"}))
        self.assertEqual(str(caught.exception), "REVIEW_SOURCE_VERSION_CHANGED")

    def test_a_conflict_or_missing_disposition_refuses_the_accept(self):
        from zonghe_runtime.desktop.backend import ServiceError

        for key in ("conflictPaths", "missingPaths"):
            backend = self._wired({"app.py": "abc"}, {"files": [], key: ["app.py"],
                                                      **({"missingPaths": []} if key == "conflictPaths" else {"conflictPaths": []})})
            with self.assertRaises(ServiceError) as caught:
                backend._assert_review_sources_current(self._membership({"app.py": "abc"}))
            self.assertEqual(str(caught.exception), "REVIEW_SOURCE_VERSION_CONFLICT")

    def test_a_file_review_without_captured_versions_fails_closed(self):
        from zonghe_runtime.desktop.backend import ServiceError

        backend = self._wired({"app.py": "changed"}, {"files": [], "conflictPaths": [], "missingPaths": []})
        for membership in (
            dict(sessionId="task-x", fileVersions=None, requiresFileVersions=True,
                 fileVersionPaths=["app.py"]),
            dict(sessionId="task-x", fileVersions={}, requiresFileVersions=True,
                 fileVersionPaths=["app.py"]),
            dict(sessionId="task-x", fileVersions={"other.py": "x"}, requiresFileVersions=True,
                 fileVersionPaths=["app.py"]),
        ):
            with self.assertRaises(ServiceError) as caught:
                backend._assert_review_sources_current(membership)
            self.assertEqual(str(caught.exception), "REVIEW_SOURCE_VERSION_UNAVAILABLE")

    def test_a_model_only_review_without_versions_needs_no_file_binding(self):
        backend = self._wired({"app.py": "changed"}, {"files": [], "conflictPaths": [], "missingPaths": []})
        backend._assert_review_sources_current(dict(sessionId="task-x", fileVersions=None,
                                                    requiresFileVersions=False))

    def test_the_projection_read_is_session_bound_and_refuses_unknown_refs(self):
        from zonghe_runtime.desktop.backend import ServiceError
        from zonghe_runtime.desktop.contracts import DesktopRequest

        backend = self._wired({"app.py": "abc"}, {"files": [{"path": "app.py"}], "conflictPaths": [], "missingPaths": []})
        backend._review_presentations["review-ref-x"] = dict(sessionId="task-x", fileVersions={"app.py": "abc"},
                                                             fileVersionPaths=["app.py"])
        result = backend.handle(DesktopRequest("r1", "workbench.reviewChangeProjection",
                                               {"reviewRef": "review-ref-x"}))
        self.assertEqual(result["reviewRef"], "review-ref-x")
        self.assertEqual(result["files"][0]["path"], "app.py")
        with self.assertRaises(ServiceError) as caught:
            backend.handle(DesktopRequest("r2", "workbench.reviewChangeProjection",
                                          {"reviewRef": "unknown"}))
        self.assertEqual(str(caught.exception), "REVIEW_REF_UNKNOWN")
        backend._snapshot["activeSessionId"] = "task-other"
        with self.assertRaises(ServiceError) as caught:
            backend.handle(DesktopRequest("r3", "workbench.reviewChangeProjection",
                                          {"reviewRef": "review-ref-x"}))
        self.assertEqual(str(caught.exception), "REVIEW_SESSION_MISMATCH")

    def test_both_accept_gates_call_the_version_check(self):
        """A helper that is never called proves nothing: pin the two accept paths.

        `_queue_display_decision` (pre-queue) and `_decide_review` (pre-submit) must both call
        `_assert_review_sources_current`; a gate that exists but is unwired is not a gate.
        """
        import ast
        source = (REPO_ROOT / "src" / "zonghe_runtime" / "desktop" / "backend.py").read_text(
            encoding="utf-8")
        tree = ast.parse(source)
        callsites = []
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                for child in ast.walk(node):
                    if (isinstance(child, ast.Call)
                            and isinstance(child.func, ast.Attribute)
                            and child.func.attr == "_assert_review_sources_current"):
                        callsites.append(node.name)
        self.assertEqual(sorted(callsites), ["_decide_review", "_queue_display_decision"])

    def test_the_new_method_is_a_declared_read(self):
        from zonghe_runtime.desktop.contracts import READ_METHODS, RequestError, validate_request

        self.assertIn("workbench.reviewChangeProjection", READ_METHODS)
        request = validate_request({"requestId": "r", "method": "workbench.reviewChangeProjection",
                                    "payload": {"reviewRef": "ref"}})
        self.assertEqual(request.payload, {"reviewRef": "ref"})
        with self.assertRaises(RequestError):
            validate_request({"requestId": "r", "method": "workbench.reviewChangeProjection",
                              "payload": {"reviewRef": "ref", "extra": 1}})


if __name__ == "__main__":
    unittest.main()
