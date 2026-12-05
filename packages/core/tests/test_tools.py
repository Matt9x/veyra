import hashlib
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from veritas.contracts import ObservationStatus, SideEffectOutcome
from veritas.tools import ToolRuntime


class ToolRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root / "src").mkdir()
        (self.root / "src" / "sample.py").write_bytes(b"alpha = 1\nbeta = 2\n")
        self.runtime = ToolRuntime(self.root, allow_commands=True)

    def tearDown(self):
        self.temp.cleanup()

    def test_all_tools_are_registered(self):
        # PHASE A: three tools were added (list_tree, delete_path, move_path), so
        # this census moved from eight to eleven.
        # ADR-0048: `delegate_subagent` was added -- the read-only delegation that
        # subagent.py already implemented but the model could not reach -- so the
        # census moves from eleven to twelve.
        #
        # It is asserted exactly rather than with a subset check on purpose: a
        # tool that appears in the handler table without anyone deciding it should
        # exist is the failure this catches, and `authorize()` treats an unlisted
        # name as unknown and denies it. The count is the measurement, not a
        # target. ADR-0047 additionally pins the policy table, the definitions,
        # the handlers and the model-visible inventory to this same set.
        self.assertEqual(
            set(self.runtime.tool_names),
            {
                "list_files",
                "read_file",
                "search",
                "list_tree",
                "apply_patch",
                "delete_path",
                "move_path",
                "run_command",
                "git_status",
                "git_diff",
                "run_tests",
                "delegate_subagent",
                # ADR-0049: outbound network, refused by default in both modes.
                "web_fetch",
                "web_search",
                # ADR-0050: background jobs, COMMAND-class and bounded.
                "job_start",
                "job_list",
                "job_output",
                "job_kill",
                # ADR-0051: trusted-skill material (NON_AUTHORITATIVE).
                "skill",
                # F6 (ADR-0059): model-written Python, isolated subprocess, no tool callbacks.
                "run_code",
            },
        )

    def test_common_compatible_tool_aliases_resolve_to_internal_tools(self):
        list_result = self.runtime.call("list_directory", {"path": "."})
        search_result = self.runtime.call("search_files", {"query": "alpha", "path": "src"})
        self.assertEqual(list_result.tool, "list_files")
        self.assertEqual(search_result.tool, "search")
        self.assertEqual(list_result.status, ObservationStatus.SUCCEEDED)
        self.assertEqual(search_result.status, ObservationStatus.SUCCEEDED)

    def test_read_file_reports_lines_and_hash(self):
        result = self.runtime.call("read_file", {"path": "src/sample.py", "start_line": 1, "end_line": 1})
        self.assertEqual(result.status, ObservationStatus.SUCCEEDED)
        self.assertIn("1: alpha = 1", result.data["text"])
        self.assertEqual(result.data["content_hash"], hashlib.sha256(b"alpha = 1\nbeta = 2\n").hexdigest())

    def test_search_returns_literal_match(self):
        result = self.runtime.call("search", {"query": "beta", "path": "src"})
        self.assertEqual(result.status, ObservationStatus.SUCCEEDED)
        self.assertEqual(result.data["matches"][0]["path"], "src/sample.py")
        self.assertEqual(result.data["matches"][0]["line"], 2)

    def test_apply_patch_requires_current_hash_and_records_change(self):
        old = (self.root / "src" / "sample.py").read_bytes()
        expected_hash = hashlib.sha256(old).hexdigest()
        result = self.runtime.call(
            "apply_patch",
            {
                "changes": [
                    {
                        "op": "update",
                        "path": "src/sample.py",
                        "expected_hash": expected_hash,
                        "old_lines": ["beta = 2"],
                        "new_lines": ["beta = 3"],
                    }
                ]
            },
        )
        self.assertEqual(result.status, ObservationStatus.SUCCEEDED)
        self.assertEqual(result.side_effect_outcome, SideEffectOutcome.APPLIED)
        self.assertEqual((self.root / "src" / "sample.py").read_text(encoding="utf-8"), "alpha = 1\nbeta = 3\n")
        self.assertEqual(result.affected_files, ["src/sample.py"])

    def test_apply_patch_rejects_stale_baseline_without_writing(self):
        result = self.runtime.call(
            "apply_patch",
            {
                "changes": [
                    {
                        "op": "update",
                        "path": "src/sample.py",
                        "expected_hash": "stale",
                        "old_lines": ["beta = 2"],
                        "new_lines": ["beta = 4"],
                    }
                ]
            },
        )
        self.assertEqual(result.status, ObservationStatus.DENIED)
        self.assertEqual(result.error_class, "STALE_BASELINE")
        self.assertEqual((self.root / "src" / "sample.py").read_bytes(), b"alpha = 1\nbeta = 2\n")

    def test_apply_patch_normalizes_numbered_read_lines_and_replace_operation(self):
        old = (self.root / "src" / "sample.py").read_bytes()
        expected_hash = hashlib.sha256(old).hexdigest()
        result = self.runtime.call(
            "apply_patch",
            {
                "changes": [
                    {
                        "op": "replace",
                        "path": "src/sample.py",
                        "expected_hash": expected_hash,
                        "old_lines": ["2: beta = 2"],
                        "new_lines": ["2: beta = 5"],
                    }
                ]
            },
        )
        self.assertEqual(result.status, ObservationStatus.SUCCEEDED)
        self.assertEqual((self.root / "src" / "sample.py").read_bytes(), b"alpha = 1\nbeta = 5\n")

    def test_apply_patch_normalizes_embedded_numbered_read_lines(self):
        old = (self.root / "src" / "sample.py").read_bytes()
        expected_hash = hashlib.sha256(old).hexdigest()
        result = self.runtime.call(
            "apply_patch",
            {
                "changes": [
                    {
                        "op": "update",
                        "path": "src/sample.py",
                        "expected_hash": expected_hash,
                        "old_lines": ["1: alpha = 1\n2: beta = 2"],
                        "new_lines": ["1: alpha = 3\n2: beta = 4"],
                    }
                ]
            },
        )
        self.assertEqual(result.status, ObservationStatus.SUCCEEDED)
        self.assertEqual((self.root / "src" / "sample.py").read_bytes(), b"alpha = 3\nbeta = 4\n")

    def test_path_escape_is_denied_without_writing(self):
        result = self.runtime.call("read_file", {"path": "../outside.txt"})
        self.assertEqual(result.status, ObservationStatus.DENIED)
        self.assertEqual(result.error_class, "POLICY_DENIED")

    def test_run_command_records_exit_and_output(self):
        result = self.runtime.call(
            "run_command",
            {"argv": [sys.executable, "-c", "print('hello')"], "cwd": ".", "timeout_s": 10},
        )
        self.assertEqual(result.status, ObservationStatus.SUCCEEDED)
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(result.data["stdout"].strip(), "hello")

    def test_run_tests_returns_one_result_per_command(self):
        result = self.runtime.call(
            "run_tests",
            {
                "commands": [
                    [sys.executable, "-c", "print('one')"],
                    [sys.executable, "-c", "print('two')"],
                ],
                "cwd": ".",
            },
        )
        self.assertEqual(result.status, ObservationStatus.SUCCEEDED)
        self.assertEqual(len(result.data["results"]), 2)

    def test_commands_are_denied_without_explicit_command_permission(self):
        restricted = ToolRuntime(self.root)
        result = restricted.call("run_command", {"argv": [sys.executable, "-c", "print('no')"]})
        self.assertEqual(result.status, ObservationStatus.DENIED)
        self.assertEqual(result.error_class, "POLICY_DENIED")

    def test_command_timeout_is_outcome_unknown(self):
        result = self.runtime.call(
            "run_command",
            {"argv": [sys.executable, "-c", "import time; time.sleep(2)"], "cwd": ".", "timeout_s": 1},
        )
        self.assertEqual(result.status, ObservationStatus.OUTCOME_UNKNOWN)
        self.assertEqual(result.side_effect_outcome, SideEffectOutcome.UNKNOWN)

    def test_command_output_redacts_secret_environment_values(self):
        with patch.dict(os.environ, {"VERITAS_TEST_SECRET": "fixture-secret-value"}, clear=False):
            result = self.runtime.call(
                "run_command",
                {"argv": [sys.executable, "-c", "import os; print(os.environ.get('VERITAS_TEST_SECRET', 'missing'))"], "cwd": "."},
            )
        self.assertNotIn("fixture-secret-value", result.data["stdout"])
        self.assertIn("missing", result.data["stdout"])

    def test_sensitive_file_is_denied_at_read_boundary(self):
        (self.root / ".env").write_bytes(b"OPENAI_API_KEY=fixture-secret-value\n")
        result = self.runtime.call("read_file", {"path": ".env"})
        self.assertEqual(result.status, ObservationStatus.DENIED)
        self.assertEqual(result.error_class, "POLICY_DENIED")

    def test_git_tools_return_structured_failure_outside_a_git_repo(self):
        status = self.runtime.call("git_status", {})
        diff = self.runtime.call("git_diff", {})
        self.assertEqual(status.tool, "git_status")
        self.assertEqual(diff.tool, "git_diff")
        self.assertEqual(status.status, ObservationStatus.FAILED)
        self.assertEqual(diff.status, ObservationStatus.FAILED)


if __name__ == "__main__":
    unittest.main()


class ApplyPatchCreateAliasTests(unittest.TestCase):
    """Beta failure fix (R0-deepseek, 2026-09-11): models reach for field names
    other than 'content' on op=create; the tool must accept the common aliases
    and, when it still cannot, say exactly which keys were sent."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "ws"
        self.root.mkdir(parents=True)
        self.runtime = ToolRuntime(self.root, allow_writes=True, allow_commands=False)

    def test_create_accepts_text_alias(self):
        result = self.runtime.call(
            "apply_patch",
            {"changes": [{"op": "create", "path": "new.md", "text": "# created\n"}]},
        )
        self.assertEqual(result.status, ObservationStatus.SUCCEEDED)
        self.assertEqual((self.root / "new.md").read_text(encoding="utf-8"), "# created\n")

    def test_create_accepts_list_new_lines_alias(self):
        result = self.runtime.call(
            "apply_patch",
            {"changes": [{"op": "create", "path": "new.md", "new_lines": ["a", "b"]}]},
        )
        self.assertEqual(result.status, ObservationStatus.SUCCEEDED)
        self.assertEqual((self.root / "new.md").read_text(encoding="utf-8"), "a\nb")

    def test_create_failure_names_the_keys_that_were_sent(self):
        result = self.runtime.call(
            "apply_patch",
            {"changes": [{"op": "create", "path": "new.md", "body": "x"}]},
        )
        self.assertEqual(result.status, ObservationStatus.FAILED)
        self.assertIn("body", (result.data or {}).get("message", "") + str(result.data or ""))


class ReadEconomyTests(unittest.TestCase):
    """Beta failure fix (R1 att2/att3, 2026-09-11): models re-read files dozens
    of times while thinking; the conversation zone explodes, compaction
    collapses it, and the model loses the failing-test payload it needs. A
    re-read of an UNCHANGED range returns a compact receipt with the SAME
    evidence ref instead of the full text."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "ws"
        self.root.mkdir(parents=True)
        (self.root / "sample.py").write_text("alpha = 1\nbeta = 2\n", encoding="utf-8")
        self.runtime = ToolRuntime(self.root, allow_writes=True, allow_commands=False)

    def test_reread_of_unchanged_range_returns_compact_receipt(self):
        first = self.runtime.call("read_file", {"path": "sample.py"})
        self.assertEqual(first.status, ObservationStatus.SUCCEEDED)
        self.assertIn("alpha = 1", first.data["text"])

        second = self.runtime.call("read_file", {"path": "sample.py"})
        self.assertEqual(second.status, ObservationStatus.SUCCEEDED)
        self.assertNotIn("text", second.data)
        self.assertEqual(second.data["unchanged_since"], first.invocation_id)
        # evidence ref identical: completion evidence unaffected
        self.assertEqual(second.evidence_refs, first.evidence_refs)

    def test_cache_is_per_runtime_and_invalidated_by_change(self):
        self.runtime.call("read_file", {"path": "sample.py"})
        (self.root / "sample.py").write_text("alpha = 1\nbeta = 3\n", encoding="utf-8")
        again = self.runtime.call("read_file", {"path": "sample.py"})
        # content changed -> full text comes back, no receipt
        self.assertIn("text", again.data)
        self.assertNotIn("unchanged_since", again.data)

        # and a FRESH runtime (fresh process/run) re-serves the full text
        fresh = ToolRuntime(self.root, allow_writes=True, allow_commands=False)
        served = fresh.call("read_file", {"path": "sample.py"})
        self.assertIn("beta = 3", served.data["text"])


class BarePythonResolutionTests(unittest.TestCase):
    """G campaign tool-UX fix: bare `python` argv[0] must resolve to the
    interpreter running Veritas (Windows App Paths can hijack `python` to an
    interpreter without pytest/pydantic no matter what PATH says)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "ws"
        self.root.mkdir(parents=True)
        self.runtime = ToolRuntime(self.root, allow_writes=True, allow_commands=True)

    def test_bare_python_runs_with_the_veritas_interpreter(self):
        import sys as _sys

        result = self.runtime.call("run_command", {"argv": ["python", "-c", "import sys; print(sys.executable)"]})
        self.assertEqual(result.status, ObservationStatus.SUCCEEDED)
        self.assertIn(_sys.executable, result.data.get("stdout", ""))

    def test_explicit_absolute_path_is_untouched(self):
        import sys as _sys

        result = self.runtime.call("run_command", {"argv": [_sys.executable, "-c", "print('explicit')"]})
        self.assertEqual(result.status, ObservationStatus.SUCCEEDED)
        self.assertIn("explicit", result.data.get("stdout", ""))
