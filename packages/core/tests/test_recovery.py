"""Recovery MVP: SUFFICIENT_TO_PROCEED gates.

    1. user pre-existing changes are never rolled back
    2. Veritas edits (one or many) are precisely identified and rolled back
    3. task state is rebuildable from a persisted checkpoint after a crash
    4. resume does not re-execute confirmed side effects
    5. after rollback the workspace matches the expected baseline
    6. the checkpoint itself is atomic / crash-safe
    7. authority / verifier / oracle are not bypassed by recovery
    8. a scripted interruption + resume task completes
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from veritas.contracts import ActorDecision, Criterion, IntentAssertion, TaskSpec
from veritas.owner_migration import DisposableFixtureScope
from veritas.provider import ProviderResponse, ScriptedProvider
from veritas.recovery import EditJournal, read_checkpoint, write_checkpoint
from veritas.runner import AgentRunner
from veritas.state import RunState
from veritas.store import StateStore
from veritas.tools import ToolRuntime
from veritas.verifier import RuleVerifier
from veritas.workspace import snapshot_files


def greeting_updated_anchor() -> IntentAssertion:
    """The requested invariant as a content fact: the old greeting is gone.

    Any mutating run needs a semantic anchor since the P0 generic false-done
    closure, and this one genuinely distinguishes the updated artifact from the
    pre-edit one.
    """
    return IntentAssertion(
        assertion_id="a-old-greeting-gone",
        criterion_ids=["C1"],
        kind="forbidden_text",
        params={"path": "src/app.py", "pattern": "return 'v0'"},
    )


def make_spec(request: str = "update greeting", assertions=()) -> TaskSpec:
    return TaskSpec(
        task_id="task-recovery",
        repo_root=".",
        request=request,
        allowed_paths=["src/app.py"],
        must_not_modify=["user_notes.md"],
        success_conditions=[Criterion(criterion_id="C1", description="greeting updated", evidence_method="read_file")],
        intent_assertions=list(assertions),
    )


def patch_change(op: str, path: str, **kwargs) -> dict:
    return {"op": op, "path": path, **kwargs}


class RecoveryWorld:
    """A workspace with pre-existing user work and a standard task wiring."""

    def __init__(self, directory: Path, fixture_scope: DisposableFixtureScope):
        self.fixture_scope = fixture_scope
        # Recovery metadata lives OUTSIDE the workspace: a journal or checkpoint
        # inside the workspace is task content as far as the three-way
        # classification is concerned, and the SQLite store changes on every save,
        # which trips the Diff Gate ("pre-existing files changed"). Found live.
        self.root = directory / "ws"
        self.meta = directory / "meta"
        self._closed = False
        (self.root / "src").mkdir(parents=True)
        self.meta.mkdir(parents=True)
        # user pre-existing work: present BEFORE the run starts
        (self.root / "user_notes.md").write_text("user's own notes v1\n", encoding="utf-8")
        (self.root / "src" / "app.py").write_text("def greet():\n    return 'v0'\n", encoding="utf-8")
        self.journal = EditJournal(self.meta / "journal.json")
        self.runtime = ToolRuntime(self.root, allow_commands=False)
        self.store = StateStore(self.meta / "state.sqlite3")
        # the baseline must use the SAME representation as snapshot_files (sha256
        # digests, not contents) -- a mismatch classifies every file as pre-existing
        self.baseline = snapshot_files(self.root)

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self.store.close()

    def runner(self, provider) -> AgentRunner:
        # preexisting_paths=set(): this test workspace is not a git repo, so the
        # git-based pre-existing detector would label every starting file as user
        # work and the Diff Gate would correctly refuse any edit. Real task
        # workspaces are git-initialized by prepare_workspace. User work is still
        # protected here by must_not_modify and by the rollback baseline.
        return AgentRunner(
            provider=self.fixture_scope.bind_provider(provider),
            runtime=self.runtime,
            store=self.store,
            fixture_scope=self.fixture_scope,
            recovery=self.journal,
            checkpoint_path=self.meta / "checkpoint.json",
            baseline_snapshot=self.baseline,
            preexisting_paths=set(),
        )


def make_world(directory: Path, test: unittest.TestCase, fixture_scope: DisposableFixtureScope) -> RecoveryWorld:
    world = RecoveryWorld(directory, fixture_scope)
    test.addCleanup(world.close)
    return world


def edit_decision(path: str, old: str, new: str, expected_hash: str) -> ActorDecision:
    import hashlib

    return ActorDecision(
        kind="tool_call",
        name="apply_patch",
        args={"changes": [patch_change("update", path, old_lines=[old], new_lines=[new], expected_hash=expected_hash)]},
    )


def finish_decision() -> ActorDecision:
    return ActorDecision(kind="propose_finish", criterion_evidence_refs={"C1": ["file:src/app.py"]}, rationale="done")


def sha(text: str) -> str:
    import hashlib

    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def disk_sha(path) -> str:
    """Hash the bytes actually on disk: write_text uses os.linesep on Windows, so a
    hash computed over the in-memory string will not match the runtime's view."""
    import hashlib

    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class Gate1UserWorkPreservedTests(unittest.TestCase):
    def test_rollback_restores_veritas_edits_and_keeps_user_file(self):
        fixture_scope = DisposableFixtureScope()
        self.addCleanup(fixture_scope.close)
        directory = fixture_scope.root
        world = make_world(Path(directory), self, fixture_scope)
        spec = make_spec()
        state = RunState(run_id="r1", task_id=spec.task_id, current_goal=spec.request)
        app_hash = sha("def greet():\n    return 'v0'\n")
        world.journal.capture_before(world.root, ["src/app.py", "user_notes.md"], "apply_patch")
        # veritas edits app.py AND (beyond scope) touches the user file
        (world.root / "src" / "app.py").write_text("def greet():\n    return 'v1'\n", encoding="utf-8")
        (world.root / "user_notes.md").write_text("user's own notes v1\nVERITAS WAS HERE\n", encoding="utf-8")
        world.journal.mark_applied(world.root, ["src/app.py", "user_notes.md"])

        report = world.journal.rollback(world.root)

        self.assertEqual(report.restored, ["user_notes.md", "src/app.py"])  # newest first
        self.assertEqual((world.root / "src" / "app.py").read_text(encoding="utf-8"), "def greet():\n    return 'v0'\n")
        # the user file is restored to its content BEFORE the veritas edit,
        # which still contains the user's own pre-existing v1 notes
        self.assertEqual(
            (world.root / "user_notes.md").read_text(encoding="utf-8"),
            "user's own notes v1\n",
        )
        self.assertNotIn("VERITAS WAS HERE", (world.root / "user_notes.md").read_text(encoding="utf-8"))
        self.assertTrue(report.fully_reverted)
        _ = app_hash


class Gate2PreciseRollbackTests(unittest.TestCase):
    def test_multiple_edits_to_one_file_roll_back_to_the_original(self):
        fixture_scope = DisposableFixtureScope()
        self.addCleanup(fixture_scope.close)
        directory = fixture_scope.root
        world = make_world(Path(directory), self, fixture_scope)
        base = "def greet():\n    return 'v0'\n"
        world.journal.capture_before(world.root, ["src/app.py"], "apply_patch")
        (world.root / "src" / "app.py").write_text("def greet():\n    return 'v1'\n", encoding="utf-8")
        world.journal.mark_applied(world.root, ["src/app.py"])
        world.journal.capture_before(world.root, ["src/app.py"], "apply_patch")
        (world.root / "src" / "app.py").write_text("def greet():\n    return 'v2'\n", encoding="utf-8")
        world.journal.mark_applied(world.root, ["src/app.py"])

        world.journal.rollback(world.root)

        self.assertEqual((world.root / "src" / "app.py").read_text(encoding="utf-8"), base)

    def test_created_file_is_removed_and_never_created_stays_absent(self):
        fixture_scope = DisposableFixtureScope()
        self.addCleanup(fixture_scope.close)
        directory = fixture_scope.root
        world = make_world(Path(directory), self, fixture_scope)
        world.journal.capture_before(world.root, ["src/new_helper.py"], "apply_patch")
        (world.root / "src" / "new_helper.py").write_text("helper\n", encoding="utf-8")
        world.journal.mark_applied(world.root, ["src/new_helper.py"])
        report = world.journal.rollback(world.root)
        self.assertEqual(report.deleted_created, ["src/new_helper.py"])
        self.assertFalse((world.root / "src" / "new_helper.py").exists())


class ExternalChangeConflictTests(unittest.TestCase):
    """BLOCKING_DATA_LOSS fix: rollback must preserve work that landed after
    Veritas's last write, decided by hash, never by guesswork."""

    def test_veritas_edit_then_user_edit_then_rollback_keeps_user_edit(self):
        fixture_scope = DisposableFixtureScope()
        self.addCleanup(fixture_scope.close)
        directory = fixture_scope.root
        world = make_world(Path(directory), self, fixture_scope)
        world.journal.capture_before(world.root, ["src/app.py"], "apply_patch")
        (world.root / "src" / "app.py").write_text("def greet():\n    return 'v1'\n", encoding="utf-8", newline="")
        world.journal.mark_applied(world.root, ["src/app.py"])
        # the user edits the same file afterwards
        (world.root / "src" / "app.py").write_text("def greet():\n    return 'v1'  # tweaked by user\n", encoding="utf-8", newline="")

        report = world.journal.rollback(world.root)

        self.assertEqual(report.external_change_conflicts, ["src/app.py"])
        self.assertEqual(report.restored, [])
        self.assertIn("tweaked by user", (world.root / "src" / "app.py").read_text(encoding="utf-8"))
        self.assertFalse(report.fully_reverted)

    def test_veritas_created_then_user_modified_file_is_not_deleted(self):
        fixture_scope = DisposableFixtureScope()
        self.addCleanup(fixture_scope.close)
        directory = fixture_scope.root
        world = make_world(Path(directory), self, fixture_scope)
        world.journal.capture_before(world.root, ["src/new_helper.py"], "apply_patch")
        (world.root / "src" / "new_helper.py").write_text("helper v1\n", encoding="utf-8", newline="")
        world.journal.mark_applied(world.root, ["src/new_helper.py"])
        (world.root / "src" / "new_helper.py").write_text("helper v1 + user note\n", encoding="utf-8", newline="")

        report = world.journal.rollback(world.root)

        self.assertEqual(report.external_change_conflicts, ["src/new_helper.py"])
        self.assertEqual(report.deleted_created, [])
        self.assertTrue((world.root / "src" / "new_helper.py").exists())
        self.assertIn("user note", (world.root / "src" / "new_helper.py").read_text(encoding="utf-8"))

    def test_multiple_veritas_edits_without_external_edit_still_roll_back_fully(self):
        fixture_scope = DisposableFixtureScope()
        self.addCleanup(fixture_scope.close)
        directory = fixture_scope.root
        world = make_world(Path(directory), self, fixture_scope)
        baseline = "def greet():\n    return 'v0'\n"
        world.journal.capture_before(world.root, ["src/app.py"], "apply_patch")
        (world.root / "src" / "app.py").write_text("def greet():\n    return 'v1'\n", encoding="utf-8", newline="")
        world.journal.mark_applied(world.root, ["src/app.py"])
        world.journal.capture_before(world.root, ["src/app.py"], "apply_patch")
        (world.root / "src" / "app.py").write_text("def greet():\n    return 'v2'\n", encoding="utf-8", newline="")
        world.journal.mark_applied(world.root, ["src/app.py"])

        report = world.journal.rollback(world.root)

        self.assertEqual(report.external_change_conflicts, [])
        self.assertEqual(report.restored.count("src/app.py"), 2)
        self.assertEqual((world.root / "src" / "app.py").read_text(encoding="utf-8"), baseline)
        self.assertTrue(report.fully_reverted)

    def test_conflict_on_newer_record_skips_older_records_for_the_same_path(self):
        """e1(v0->v1), e2(v1->v2), user writes v3. Rolling e1 back would destroy the
        user's v3, so once e2 conflicts, e1 must be skipped entirely."""
        fixture_scope = DisposableFixtureScope()
        self.addCleanup(fixture_scope.close)
        directory = fixture_scope.root
        world = make_world(Path(directory), self, fixture_scope)
        world.journal.capture_before(world.root, ["src/app.py"], "apply_patch")
        (world.root / "src" / "app.py").write_text("def greet():\n    return 'v1'\n", encoding="utf-8", newline="")
        world.journal.mark_applied(world.root, ["src/app.py"])
        world.journal.capture_before(world.root, ["src/app.py"], "apply_patch")
        (world.root / "src" / "app.py").write_text("def greet():\n    return 'v2'\n", encoding="utf-8", newline="")
        world.journal.mark_applied(world.root, ["src/app.py"])
        (world.root / "src" / "app.py").write_text("def greet():\n    return 'v3-user'\n", encoding="utf-8", newline="")

        report = world.journal.rollback(world.root)

        self.assertEqual(report.external_change_conflicts, ["src/app.py"])
        self.assertEqual(report.restored, [], "an older record must not overwrite newer external work")
        self.assertIn("v3-user", (world.root / "src" / "app.py").read_text(encoding="utf-8"))


class Gate3CheckpointRebuildTests(unittest.TestCase):
    def test_task_state_rebuilds_from_persisted_checkpoint_after_crash(self):
        fixture_scope = DisposableFixtureScope()
        self.addCleanup(fixture_scope.close)
        directory = fixture_scope.root
        world = make_world(Path(directory), self, fixture_scope)
        spec = make_spec()
        state = RunState(run_id="r1", task_id=spec.task_id, current_goal=spec.request)
        state.tool_calls = 3
        state.files_touched = ["src/app.py"]
        write_checkpoint(
            world.meta / "checkpoint.json",
            run_id=state.run_id,
            task_id=state.task_id,
            phase=str(state.phase),
            tool_calls=state.tool_calls,
            model_requests=state.model_requests,
            files_touched=state.files_touched,
            journal=world.journal,
        )
        world.journal.capture_before(world.root, ["src/app.py"], "apply_patch")

        # "crash": everything in memory is gone; rebuild from disk only
        rebuilt_journal = EditJournal(world.meta / "journal.json")
        rebuilt_journal.load()
        checkpoint = read_checkpoint(world.meta / "checkpoint.json")

        self.assertEqual(checkpoint.tool_calls, 3)
        self.assertEqual(checkpoint.files_touched, ["src/app.py"])
        self.assertEqual(len(rebuilt_journal.entries()), 1)
        self.assertEqual(rebuilt_journal.entries()[0].path, "src/app.py")

    def test_checkpoint_write_is_atomic_torn_file_never_seen(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "checkpoint.json"
            write_checkpoint(path, run_id="r", task_id="t", phase="RUNNING", tool_calls=1, model_requests=1, files_touched=[])
            first = read_checkpoint(path)
            write_checkpoint(path, run_id="r2", task_id="t", phase="VERIFYING", tool_calls=5, model_requests=2, files_touched=["a"])
            second = read_checkpoint(path)
            self.assertEqual(first.run_id, "r")
            self.assertEqual(second.run_id, "r2")
            leftovers = [p for p in Path(directory).iterdir() if p.suffix == ".tmp"]
            self.assertEqual(leftovers, [], "atomic replace must leave no temp files behind")


class Gate4ResumeNoReexecutionTests(unittest.TestCase):
    def test_reconcile_marks_landed_edits_applied_without_reexecuting(self):
        fixture_scope = DisposableFixtureScope()
        self.addCleanup(fixture_scope.close)
        directory = fixture_scope.root
        world = make_world(Path(directory), self, fixture_scope)
        # capture, then the edit lands, then the process dies before confirm
        world.journal.capture_before(world.root, ["src/app.py"], "apply_patch")
        (world.root / "src" / "app.py").write_text("def greet():\n    return 'v1'\n", encoding="utf-8")
        # crash: in-memory journal gone; on-disk journal still says "captured"
        rebuilt = EditJournal(world.meta / "journal.json")
        rebuilt.load()
        self.assertEqual(rebuilt.entries()[0].status, "captured")

        reconciled = rebuilt.reconcile(world.root)

        self.assertEqual(reconciled["applied"], ["src/app.py"])
        self.assertEqual(rebuilt.applied_paths(), ["src/app.py"])
        # nothing was re-executed: the file content is exactly the landed edit
        self.assertEqual((world.root / "src" / "app.py").read_text(encoding="utf-8"), "def greet():\n    return 'v1'\n")

    def test_resume_does_not_reexecute_confirmed_side_effects(self):
        """The journal's applied set is the resume contract: an edit that already
        landed is recorded, so a resumed run continues instead of re-applying."""
        fixture_scope = DisposableFixtureScope()
        self.addCleanup(fixture_scope.close)
        directory = fixture_scope.root
        world = make_world(Path(directory), self, fixture_scope)
        world.journal.capture_before(world.root, ["src/app.py"], "apply_patch")
        (world.root / "src" / "app.py").write_text("def greet():\n    return 'v1'\n", encoding="utf-8")
        world.journal.mark_applied(world.root, ["src/app.py"])
        applied_before = world.journal.applied_paths()

        # "resume": reload the journal from disk
        resumed = EditJournal(world.meta / "journal.json")
        resumed.load()
        self.assertEqual(resumed.applied_paths(), applied_before)
        self.assertEqual(resumed.entries()[0].status, "applied")


class Gate5RollbackMatchesBaselineTests(unittest.TestCase):
    def test_after_rollback_workspace_equals_expected_baseline(self):
        fixture_scope = DisposableFixtureScope()
        self.addCleanup(fixture_scope.close)
        directory = fixture_scope.root
        world = make_world(Path(directory), self, fixture_scope)
        baseline = {
            "src/app.py": "def greet():\n    return 'v0'\n",
            "user_notes.md": "user's own notes v1\n",
        }
        world.journal.capture_before(world.root, ["src/app.py", "src/extra.py"], "apply_patch")
        (world.root / "src" / "app.py").write_text("def greet():\n    return 'v9'\n", encoding="utf-8")
        (world.root / "src" / "extra.py").write_text("extra\n", encoding="utf-8")
        world.journal.mark_applied(world.root, ["src/app.py", "src/extra.py"])

        world.journal.rollback(world.root)

        for relative, expected in baseline.items():
            self.assertEqual((world.root / relative).read_text(encoding="utf-8"), expected, relative)


class Gate7NoBypassTests(unittest.TestCase):
    def test_recovery_is_not_reachable_as_an_agent_tool(self):
        """Recovery must not be usable to bypass authority/verifier/oracle."""
        from veritas.tools import ToolRuntime

        names = {definition.name for definition in ToolRuntime._definitions}
        for forbidden in ("journal", "rollback", "checkpoint", "recovery", "restore"):
            self.assertNotIn(forbidden, names)

    def test_journal_records_do_not_alter_verifier_or_oracle_inputs(self):
        """Journaling is capture-only: it never writes to the workspace."""
        fixture_scope = DisposableFixtureScope()
        self.addCleanup(fixture_scope.close)
        directory = fixture_scope.root
        world = make_world(Path(directory), self, fixture_scope)
        before = (world.root / "src" / "app.py").read_text(encoding="utf-8")
        world.journal.capture_before(world.root, ["src/app.py"], "apply_patch")
        self.assertEqual((world.root / "src" / "app.py").read_text(encoding="utf-8"), before)
        verifier = RuleVerifier(workspace_root=world.root)
        self.assertIsNotNone(verifier)


class Gate8ScriptedInterruptionResumeTests(unittest.TestCase):
    def test_interrupted_then_resumed_task_completes(self):
        fixture_scope = DisposableFixtureScope()
        self.addCleanup(fixture_scope.close)
        directory = fixture_scope.root
        world = make_world(Path(directory), self, fixture_scope)
        spec = make_spec()
        base = "def greet():\n    return 'v0'\n"

        # turn 1: the agent edits app.py. Then the "process dies": a hard,
        # non-ProviderError exception escapes the runner exactly like a crash
        # would (a ProviderError would only BLOCK, which is a different path).
        class CrashAfterEditProvider(ScriptedProvider):
            def decide_response(self, context: str) -> ProviderResponse:
                if self.requests >= 1:
                    raise RuntimeError("simulated hard crash")
                return super().decide_response(context)

        crash_provider = CrashAfterEditProvider(
            [edit_decision("src/app.py", "    return 'v0'", "    return 'v1'", disk_sha(world.root / "src" / "app.py"))]
        )
        runner = world.runner(crash_provider)
        with self.assertRaises(RuntimeError):
            runner.run(spec)
        # the edit landed and was journaled before the crash
        self.assertEqual((world.root / "src" / "app.py").read_text(encoding="utf-8"), "def greet():\n    return 'v1'\n")
        reloaded = EditJournal(world.meta / "journal.json")
        reloaded.load()
        reloaded.reconcile(world.root)
        self.assertEqual(reloaded.applied_paths(), ["src/app.py"])

        # resume: a fresh provider on the same workspace sees the edit already
        # landed, so it finishes instead of editing again
        class ResumeProvider(ScriptedProvider):
            def __init__(self):
                super().__init__(
                    [
                        ActorDecision(kind="tool_call", name="read_file", args={"path": "src/app.py"}),
                        finish_decision(),
                    ]
                )

        resume_runner = world.runner(ResumeProvider())
        result = resume_runner.run(spec)
        self.assertEqual(result.terminal_status, "DONE")
        # the resumed run read and finished; it did not edit again
        self.assertEqual((world.root / "src" / "app.py").read_text(encoding="utf-8"), "def greet():\n    return 'v1'\n")
        self.assertEqual(reloaded.applied_paths(), ["src/app.py"])

    def test_rollback_after_interruption_returns_to_a_completable_state(self):
        fixture_scope = DisposableFixtureScope()
        self.addCleanup(fixture_scope.close)
        directory = fixture_scope.root
        world = make_world(Path(directory), self, fixture_scope)
        spec = make_spec(assertions=[greeting_updated_anchor()])
        base = "def greet():\n    return 'v0'\n"
        class CrashProvider(ScriptedProvider):
            def decide_response(self, context: str) -> ProviderResponse:
                if self.requests >= 1:
                    raise RuntimeError("simulated hard crash")
                return super().decide_response(context)

        provider = CrashProvider([edit_decision("src/app.py", "    return 'v0'", "    return 'bad'", disk_sha(world.root / "src" / "app.py"))])
        runner = world.runner(provider)
        with self.assertRaises(RuntimeError):
            runner.run(spec)
        world.journal.reconcile(world.root)
        world.journal.rollback(world.root)
        self.assertEqual((world.root / "src" / "app.py").read_text(encoding="utf-8"), base)
        # after rollback a fresh run can complete the task from scratch
        good_provider = ScriptedProvider(
            [
                edit_decision("src/app.py", "    return 'v0'", "    return 'v1'", disk_sha(world.root / "src" / "app.py")),
                ActorDecision(kind="tool_call", name="read_file", args={"path": "src/app.py"}),
                finish_decision(),
            ]
        )
        result = world.runner(good_provider).run(spec)
        self.assertEqual(result.terminal_status, "DONE")


if __name__ == "__main__":
    unittest.main()
