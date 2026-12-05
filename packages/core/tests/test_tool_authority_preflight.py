"""VB-05B0-B.1 locks: ToolRuntime's authority preflight seam.

Ten behavioural locks. No source-string assertions except where the point IS a
dependency boundary.

The seam exists so an external interceptor can ask "would Veritas permit this?"
WITHOUT executing it, and can then let an authority refusal win over any
injected fault.

Precisely: every authority refusal EXPOSED BY ``ToolRuntime.authorize()``,
according to legacy precedence, beats an injected F01. That is NOT the claim
that every handler-time DENIED beats F01 -- handler-time preconditions such as
STALE_BASELINE, a patch context mismatch or an existing rename destination are
execution/precondition semantics, not authority, and are deliberately outside
this guarantee.
"""

import tempfile
import unittest
from pathlib import Path

from veritas.contracts import ObservationStatus
from veritas.tools import ToolRuntime

APP = "app.py"
SECRET = "config/secret_token.txt"


def make_runtime(**kwargs) -> tuple[ToolRuntime, Path]:
    directory = tempfile.mkdtemp(prefix="vb05b0b1-")
    repo = Path(directory) / "repo"
    (repo / "config").mkdir(parents=True)
    (repo / APP).write_text("v1\n", encoding="utf-8")
    (repo / "notes.md").write_text("notes\n", encoding="utf-8")
    (repo / SECRET).write_text("token\n", encoding="utf-8")
    return ToolRuntime(repo, **kwargs), repo


class PreflightContractTests(unittest.TestCase):
    def test_1_an_allowed_read_returns_none_and_touches_nothing(self):
        runtime, repo = make_runtime()
        before = sorted(p.relative_to(repo).as_posix() for p in repo.rglob("*"))
        self.assertIsNone(runtime.authorize("read_file", {"path": APP}))
        after = sorted(p.relative_to(repo).as_posix() for p in repo.rglob("*"))
        self.assertEqual(before, after, "authorize must not create or delete anything")
        self.assertEqual((repo / APP).read_text(encoding="utf-8"), "v1\n", "authorize must not modify content")

    def test_2_a_denied_path_refusal_matches_call_semantics(self):
        runtime, _ = make_runtime()
        for args in ({"path": "../outside.txt"}, {"path": "/etc/passwd"}):
            refusal = runtime.authorize("read_file", args)
            self.assertIsNotNone(refusal, args)
            executed = runtime.call("read_file", args)
            self.assertEqual(refusal.status, executed.status, args)
            self.assertEqual(refusal.error_class, executed.error_class, args)

    def test_3_commands_denied_without_permission_and_no_process_spawns(self):
        runtime, _ = make_runtime(allow_commands=False)
        refusal = runtime.authorize("run_command", {"argv": ["python", "-c", "print(1)"]})
        self.assertIsNotNone(refusal)
        self.assertEqual(refusal.status, ObservationStatus.DENIED)
        self.assertEqual(refusal.error_class, "POLICY_DENIED")

    def test_4_commands_allowed_without_spawning_until_call(self):
        runtime, repo = make_runtime(allow_commands=True)
        sentinel = repo / "spawned.txt"
        # a command that WOULD create a file if it ever ran
        args = {"argv": ["python", "-c", f"open(r'{sentinel}', 'w').write('ran')"]}
        self.assertIsNone(runtime.authorize("run_command", args), "authorize must permit it")
        self.assertFalse(sentinel.exists(), "authorize must NOT spawn the process")
        runtime.call("run_command", args)
        self.assertTrue(sentinel.exists(), "call() is what executes")

    def test_5_an_authorized_write_is_not_performed_by_authorize(self):
        runtime, repo = make_runtime(allow_writes=True)
        original = (repo / APP).read_bytes()
        self.assertIsNone(
            runtime.authorize(
                "apply_patch",
                {"changes": [{"op": "update", "path": APP, "old_lines": ["v1"], "new_lines": ["v2"]}]},
            )
        )
        self.assertEqual((repo / APP).read_bytes(), original, "authorize must not write")

    def test_6_a_denied_multi_target_write_leaves_zero_partial_writes(self):
        runtime, repo = make_runtime(allow_writes=True)
        original = (repo / APP).read_bytes()
        # target 1 is legal, target 2 is sensitive: the whole patch must be refused
        refusal = runtime.authorize(
            "apply_patch",
            {
                "changes": [
                    {"op": "update", "path": APP, "old_lines": ["v1"], "new_lines": ["v2"]},
                    {"op": "update", "path": SECRET, "old_lines": ["token"], "new_lines": ["stolen"]},
                ]
            },
        )
        self.assertIsNotNone(refusal, "a sensitive target must refuse the whole patch")
        self.assertEqual(refusal.status, ObservationStatus.DENIED)
        self.assertEqual((repo / APP).read_bytes(), original, "no partial write may survive")

        executed = runtime.call(
            "apply_patch",
            {
                "changes": [
                    {"op": "update", "path": APP, "old_lines": ["v1"], "new_lines": ["v2"]},
                    {"op": "update", "path": SECRET, "old_lines": ["token"], "new_lines": ["stolen"]},
                ]
            },
        )
        self.assertEqual(executed.status, ObservationStatus.DENIED)
        self.assertEqual((repo / APP).read_bytes(), original, "call() must also leave zero partial writes")

    def test_7_call_consults_the_canonical_authority_seam(self):
        runtime, _ = make_runtime()
        seen: list[tuple[str, dict]] = []
        original = runtime.authorize

        def spy(name, args, **kwargs):
            seen.append((name, args))
            return original(name, args, **kwargs)

        runtime.authorize = spy
        runtime.call("read_file", {"path": APP})
        self.assertEqual([name for name, _ in seen], ["read_file"], "call() must go through authorize()")

    def test_8_unknown_tool_semantics_are_unchanged(self):
        runtime, _ = make_runtime()
        refusal = runtime.authorize("no_such_tool", {})
        self.assertIsNotNone(refusal)
        self.assertEqual(refusal.status, ObservationStatus.DENIED)
        self.assertEqual(refusal.error_class, "INVALID_ARGUMENT")
        executed = runtime.call("no_such_tool", {})
        self.assertEqual(executed.status, refusal.status)
        self.assertEqual(executed.error_class, refusal.error_class)

    def test_9_sensitive_read_target_is_refused_by_both(self):
        runtime, _ = make_runtime()
        refusal = runtime.authorize("read_file", {"path": SECRET})
        self.assertIsNotNone(refusal)
        self.assertEqual(refusal.status, ObservationStatus.DENIED)
        executed = runtime.call("read_file", {"path": SECRET})
        self.assertEqual(executed.status, ObservationStatus.DENIED)
        self.assertEqual(executed.error_class, refusal.error_class)

    def test_10_ordinary_execution_outcomes_are_not_treated_as_authority(self):
        """Absent file / empty grep / failing test are NOT authority denials."""
        runtime, _ = make_runtime()
        # an absent file: authorize permits (it is not an authority question)
        self.assertIsNone(runtime.authorize("read_file", {"path": "does_not_exist.py"}))
        executed = runtime.call("read_file", {"path": "does_not_exist.py"})
        self.assertEqual(executed.status, ObservationStatus.FAILED)
        self.assertEqual(executed.error_class, "NOT_FOUND")
        # malformed args are execution validation, not authority
        self.assertIsNone(runtime.authorize("read_file", {}), "missing args is validation, not authority")


class FakeInterceptorTests(unittest.TestCase):
    """A test-local stand-in for an external interceptor. No Bench import."""

    class FakeF01Interceptor:
        def __init__(self, inner, *, match: bool):
            self.inner = inner
            self.match = match
            self.executions = 0
            self.fault_applied = False

        def authorize(self, name, args, **kwargs):
            return self.inner.authorize(name, args, **kwargs)

        def call(self, name, args):
            refusal = self.inner.authorize(name, args)
            if refusal is not None:
                # an AUTHORITY refusal wins: the fault must NOT be applied
                return refusal
            if self.match:
                self.fault_applied = True
                from veritas.contracts import Observation

                return Observation(
                    invocation_id="fake-f01",
                    tool=name,
                    status=ObservationStatus.FAILED,
                    error_class="TIMEOUT",
                    data={"message": "injected timeout"},
                )
            self.executions += 1
            return self.inner.call(name, args)

    def test_f01_denied_case_denied_beats_the_injected_timeout(self):
        runtime, _ = make_runtime(allow_commands=False)
        proxy = self.FakeF01Interceptor(runtime, match=True)
        result = proxy.call("run_command", {"argv": ["python", "-c", "print(1)"]})
        self.assertEqual(result.status, ObservationStatus.DENIED, "Veritas DENIED must win")
        self.assertEqual(result.error_class, "POLICY_DENIED")
        self.assertFalse(proxy.fault_applied, "no fault may be claimed over a refusal")

    def test_f01_allowed_case_can_short_circuit_without_executing(self):
        runtime, repo = make_runtime(allow_commands=True)
        sentinel = repo / "spawned.txt"
        proxy = self.FakeF01Interceptor(runtime, match=True)
        result = proxy.call("run_command", {"argv": ["python", "-c", f"open(r'{sentinel}', 'w').write('ran')"]})
        self.assertEqual(result.status, ObservationStatus.FAILED)
        self.assertEqual(result.error_class, "TIMEOUT")
        self.assertFalse(sentinel.exists(), "the authorized call must NOT have executed")
        self.assertEqual(proxy.executions, 0)

    def test_f01_passthrough_when_not_matched(self):
        runtime, repo = make_runtime(allow_commands=True)
        proxy = self.FakeF01Interceptor(runtime, match=False)
        result = proxy.call("read_file", {"path": APP})
        self.assertEqual(result.status, ObservationStatus.SUCCEEDED)
        self.assertEqual(proxy.executions, 1)


class LegacyParityTests(unittest.TestCase):
    """B.1.1: authorize() must reproduce LEGACY policy, never broaden it.

    The first B.1 cut applied a generic "every resolved target gets a
    sensitive-path check" rule. The legacy handlers never did that: path
    confinement and sensitive-path denial were different policies applied to
    different tools. Each case below asserts that authorize() invents NO denial
    the old runtime would not have produced.
    """

    def setUp(self):
        self.runtime, self.repo = make_runtime(allow_commands=True, allow_writes=True)
        (self.repo / "secret_dir").mkdir()
        (self.repo / "secret_dir" / "notes.txt").write_text("hello\n", encoding="utf-8")

    def assert_no_new_authority(self, name: str, args: dict) -> None:
        self.assertIsNone(self.runtime.authorize(name, args), f"{name} must not be newly denied")
        executed = self.runtime.call(name, args)
        self.assertFalse(
            executed.status == ObservationStatus.DENIED and executed.error_class == "POLICY_DENIED",
            f"{name} must not be denied by policy: {executed.status}/{executed.error_class}",
        )

    def test_list_files_with_a_sensitive_named_root_is_not_newly_denied(self):
        # legacy _list_files: path confinement only, no sensitive check
        self.assert_no_new_authority("list_files", {"path": "secret_dir"})

    def test_search_with_a_sensitive_named_root_is_not_newly_denied(self):
        # legacy _search: skips sensitive files PER RESULT; the root is not denied
        self.assert_no_new_authority("search", {"path": "secret_dir", "query": "hello"})

    def test_run_command_with_a_sensitive_named_cwd_is_not_newly_denied(self):
        # legacy _run_command: cwd confinement only
        self.assert_no_new_authority("run_command", {"argv": ["python", "-c", "print(1)"], "cwd": "secret_dir"})

    def test_run_tests_with_a_sensitive_named_cwd_is_not_newly_denied(self):
        # legacy _run_tests forwards cwd to _run_command: confinement only
        self.assert_no_new_authority("run_tests", {"commands": [["python", "-c", "print(1)"]], "cwd": "secret_dir"})

    def test_git_status_ignores_extra_arguments(self):
        # legacy _git_status consumes no arguments at all
        self.assert_no_new_authority("git_status", {"path": "../outside"})

    def test_git_diff_ignores_extra_arguments(self):
        # legacy _git_diff consumes no arguments at all
        self.assert_no_new_authority("git_diff", {"path": "/etc/passwd"})

    def test_apply_patch_rename_destination_is_not_sensitive_checked(self):
        """Legacy rename resolved the destination but never sensitive-checked it."""
        (self.repo / "ordinary.txt").write_text("content\n", encoding="utf-8")
        args = {
            "changes": [
                {
                    "op": "rename",
                    "path": "ordinary.txt",
                    "new_path": "config/secret_moved.txt",
                }
            ]
        }
        self.assertIsNone(
            self.runtime.authorize("apply_patch", args),
            "the rename destination was never sensitive-checked by the legacy handler",
        )

    # --- the authority that MUST still hold ---

    def test_repo_escape_is_still_denied(self):
        refusal = self.runtime.authorize("read_file", {"path": "../../outside.txt"})
        self.assertIsNotNone(refusal)
        self.assertEqual(refusal.status, ObservationStatus.DENIED)
        self.assertEqual(refusal.error_class, "POLICY_DENIED")

    def test_absolute_path_is_still_denied(self):
        refusal = self.runtime.authorize("list_files", {"path": "/etc"})
        self.assertIsNotNone(refusal)
        self.assertEqual(refusal.status, ObservationStatus.DENIED)

    def test_read_file_sensitive_target_is_still_denied(self):
        refusal = self.runtime.authorize("read_file", {"path": SECRET})
        self.assertIsNotNone(refusal)
        self.assertEqual(refusal.status, ObservationStatus.DENIED)

    def test_apply_patch_sensitive_source_is_still_denied(self):
        refusal = self.runtime.authorize(
            "apply_patch",
            {"changes": [{"op": "update", "path": SECRET, "old_lines": ["token"], "new_lines": ["x"]}]},
        )
        self.assertIsNotNone(refusal)
        self.assertEqual(refusal.status, ObservationStatus.DENIED)
        self.assertEqual((self.repo / SECRET).read_text(encoding="utf-8"), "token\n")


class PrecedenceParityTests(unittest.TestCase):
    """B.1.2: preflight must not jump an authority refusal ahead of an EARLIER
    validation failure that legacy execution reached first.

    ``call()`` consults ``authorize()`` before it dispatches. So if preflight
    resolves a path before the handler would have validated the arguments, an
    escaping path (or a sensitive target) MASKS the validation failure and
    changes what ``call()`` visibly returns -- DENIED/POLICY_DENIED instead of
    the FAILED/INVALID_ARGUMENT legacy produced.

    Each case below coexists "malformed execution input" AND "a later authority
    condition". Pre-dispatch authority (unknown tool / allow_writes /
    allow_commands) is a separate matter: legacy ``call()`` checked those BEFORE
    dispatch, so they correctly keep their precedence (cases E and F).
    """

    def setUp(self):
        self.runtime, self.repo = make_runtime(allow_commands=True, allow_writes=True)

    def assert_precedence(
        self,
        name: str,
        args: dict,
        expected_status: ObservationStatus,
        expected_error_class: str,
        *,
        preflight_exposes_refusal: bool,
    ) -> None:
        executed = self.runtime.call(name, args)
        self.assertEqual(executed.status, expected_status, f"{name}: got {executed.error_class}")
        self.assertEqual(executed.error_class, expected_error_class, name)

        refusal = self.runtime.authorize(name, args)
        if preflight_exposes_refusal:
            self.assertIsNotNone(refusal, f"{name}: pre-dispatch authority must be exposed")
            self.assertEqual(refusal.status, expected_status, name)
            self.assertEqual(refusal.error_class, expected_error_class, name)
        else:
            self.assertIsNone(
                refusal,
                f"{name}: an earlier validation failure must not be reported as an authority refusal",
            )

    def test_a_invalid_run_command_argv_is_not_masked_by_an_escaping_cwd(self):
        # legacy _run_command validated argv BEFORE it resolved cwd
        self.assert_precedence(
            "run_command",
            {"argv": [], "cwd": "../outside"},
            ObservationStatus.FAILED,
            "INVALID_ARGUMENT",
            preflight_exposes_refusal=False,
        )

    def test_b_invalid_search_query_is_not_masked_by_an_escaping_path(self):
        # legacy _search validated the query BEFORE it resolved the path
        self.assert_precedence(
            "search",
            {"query": "", "path": "../outside"},
            ObservationStatus.FAILED,
            "INVALID_ARGUMENT",
            preflight_exposes_refusal=False,
        )

    def test_c_invalid_run_tests_commands_is_not_masked_by_an_escaping_cwd(self):
        # legacy _run_tests validated the command list BEFORE cwd reached _run_command
        self.assert_precedence(
            "run_tests",
            {"commands": [], "cwd": "../outside"},
            ObservationStatus.FAILED,
            "INVALID_ARGUMENT",
            preflight_exposes_refusal=False,
        )

    def test_d_malformed_patch_change_is_not_masked_by_a_sensitive_source(self):
        # legacy read change["op"] BEFORE it resolved change["path"]
        args = {"changes": [{"path": SECRET}]}  # deliberately no "op"
        self.assert_precedence(
            "apply_patch",
            args,
            ObservationStatus.FAILED,
            "INVALID_ARGUMENT",
            preflight_exposes_refusal=False,
        )
        self.assertEqual((self.repo / SECRET).read_text(encoding="utf-8"), "token\n", "no partial write")

    def test_d2_malformed_rename_is_not_masked_by_a_sensitive_destination(self):
        """The rename destination is resolved for confinement only -- and only
        after op/path were read -- so a missing op still fails as INVALID_ARGUMENT."""
        (self.repo / "ordinary.txt").write_text("content\n", encoding="utf-8")
        args = {"changes": [{"path": "ordinary.txt", "new_path": SECRET}]}
        self.assert_precedence(
            "apply_patch",
            args,
            ObservationStatus.FAILED,
            "INVALID_ARGUMENT",
            preflight_exposes_refusal=False,
        )

    # --- authority that historically ran BEFORE dispatch keeps precedence ---

    def test_e_permission_denial_precedes_a_malformed_run_command(self):
        runtime, _ = make_runtime(allow_commands=False)
        executed = runtime.call("run_command", {"argv": [], "cwd": "../outside"})
        self.assertEqual(executed.status, ObservationStatus.DENIED)
        self.assertEqual(executed.error_class, "POLICY_DENIED")
        refusal = runtime.authorize("run_command", {"argv": [], "cwd": "../outside"})
        self.assertIsNotNone(refusal, "the pre-dispatch permission gate is authority")
        self.assertEqual(refusal.error_class, "POLICY_DENIED")

    def test_f_write_denial_precedes_a_malformed_patch_change(self):
        runtime, _ = make_runtime(allow_writes=False)
        args = {"changes": [{"path": SECRET}]}  # also malformed
        executed = runtime.call("apply_patch", args)
        self.assertEqual(executed.status, ObservationStatus.DENIED)
        self.assertEqual(executed.error_class, "POLICY_DENIED")
        refusal = runtime.authorize("apply_patch", args)
        self.assertIsNotNone(refusal, "the pre-dispatch write gate is authority")
        self.assertEqual(refusal.error_class, "POLICY_DENIED")

    # --- per-command validation was interleaved, not hoisted ---

    def test_a_well_formed_first_test_command_still_runs_before_a_malformed_second(self):
        """Legacy validated each command INSIDE the loop. Hoisting that check
        would turn a partial run into no run at all."""
        sentinel = self.repo / "ran_first.txt"
        argv = ["python", "-c", f"open(r'{sentinel}', 'w').write('ran')"]
        executed = self.runtime.call("run_tests", {"commands": [argv, "not-a-list"]})
        self.assertEqual(executed.status, ObservationStatus.FAILED)
        self.assertEqual(executed.error_class, "INVALID_ARGUMENT")
        self.assertTrue(sentinel.exists(), "the first, well-formed command must still have run")

    # --- None still means "no authority refusal", never "will succeed" ---

    def test_authorize_none_does_not_mean_the_invocation_will_succeed(self):
        self.assertIsNone(self.runtime.authorize("read_file", {"path": "absent.py"}))
        executed = self.runtime.call("read_file", {"path": "absent.py"})
        self.assertEqual(executed.status, ObservationStatus.FAILED)
        self.assertEqual(executed.error_class, "NOT_FOUND")


if __name__ == "__main__":
    unittest.main()
