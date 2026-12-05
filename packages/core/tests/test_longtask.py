"""Long-Task MVP: SUFFICIENT_TO_PROCEED gates.

Nine machine proofs, one per mandated claim:

    P1  subgoal state survives checkpoint/resume
    P2  completed side effects do not execute twice
    P3  pause -> fresh process -> resume continues from the unfinished subgoal
    P4  user steering changes the current goal but cannot expand authority
    P5  task/project memory scope does not leak
    P6  L1 snapshot stays stable during the task; L2 recall enters Z3 only at
        registered trigger points
    P7  hard budget stays enforced across resume (a fresh process never resets it)
    P8  crash -> resume -> final verification ends in a legitimate DONE
    P9  the Verifier remains the sole DONE authority

Design constraints under test: TaskSpec stays the authority; resume reuses the
Recovery machinery (journal -> reconcile -> checkpoint counters); no second
crash-recovery path exists.
"""

from __future__ import annotations

import unittest
from pathlib import Path

from veritas.contracts import ActorDecision, Budget, Criterion, IntentAssertion, TaskSpec
from veritas.context import ContextBuilder
from veritas.context_compiler import ContextCompiler
from veritas.longtask import LongTaskController, RECALL_TRIGGERS
from veritas.memory import EpisodicMemory, HotProjectMemory
from veritas.owner_migration import DisposableFixtureScope
from veritas.provider import ScriptedProvider
from veritas.recovery import EditJournal, write_checkpoint
from veritas.runner import AgentRunner
from veritas.state import RunState
from veritas.store import StateStore
from veritas.tools import ToolRuntime
from veritas.verifier import RuleVerifier
from veritas.workspace import snapshot_files


def zone_of(context: str, zone: str) -> str:
    for line in context.splitlines():
        if line.startswith(f"\u27e6{zone}:"):
            return line
    raise AssertionError(f"zone {zone} missing")


def patch_change(op: str, path: str, **kwargs) -> dict:
    return {"op": op, "path": path, **kwargs}


def sha(text: str) -> str:
    import hashlib

    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def disk_sha(path) -> str:
    import hashlib

    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def make_spec(**overrides) -> TaskSpec:
    from veritas.contracts import Budget

    budget = overrides.pop("budget", None) or Budget()
    fields = dict(
        task_id="task-long-1",
        repo_root=".",
        request="update the greeting and add the license header",
        allowed_paths=["src/app.py"],
        must_not_modify=["user_notes.md"],
        success_conditions=[Criterion(criterion_id="C1", description="app.py updated", evidence_method="read_file")],
        budget=budget,
    )
    fields.update(overrides)
    return TaskSpec(**fields)


def edit_decision(path: str, old: str, new: str) -> ActorDecision:
    return ActorDecision(
        kind="tool_call",
        name="apply_patch",
        args={"changes": [patch_change("update", path, old_lines=[old], new_lines=[new], expected_hash=disk_hash_cache.get(path, ""))]},
    )


# disk hashes must be computed at call time; the helper above reads this cache
# which each test populates right before scripting the decision
disk_hash_cache: dict[str, str] = {}


def read_decision(path: str) -> ActorDecision:
    return ActorDecision(kind="tool_call", name="read_file", args={"path": path})


def finish_decision() -> ActorDecision:
    return ActorDecision(kind="propose_finish", criterion_evidence_refs={"C1": ["file:src/app.py"]}, rationale="app.py holds both changes")


class LongTaskWorld:
    """A workspace + meta dir + all long-task wiring, resettable per 'process'.

    Calling ``next_process()`` closes the current store and rebuilds EVERY
    in-process object (runtime, journal, store, controller) from the same meta
    dir -- the closest a unit test gets to dying and coming back.
    """

    def __init__(self, directory: Path, test: unittest.TestCase, fixture_scope: DisposableFixtureScope):
        self.fixture_scope = fixture_scope
        self.root = directory / "ws"
        self.meta = directory / "meta"
        # deterministic clock shared by every 'process' (like wall time would be)
        self.clock_holder = [0.0]
        (self.root / "src").mkdir(parents=True)
        self.meta.mkdir(parents=True)
        (self.root / "user_notes.md").write_text("user's own notes\n", encoding="utf-8")
        (self.root / "src" / "app.py").write_text("def greet():\n    return 'v0'\n", encoding="utf-8")
        self.test = test
        self._stores: list[StateStore] = []
        self._memories: list = []
        self.controller: LongTaskController | None = None
        self._build_process()

    def _build_process(self) -> None:
        if self.controller is not None:
            self.controller.hot_memory = self.hot_memory
            self.controller.episodic_memory = self.episodic_memory
        self.journal = EditJournal(self.meta / "journal.json")
        self.runtime = ToolRuntime(self.root, allow_commands=False)
        store = StateStore(self.meta / "state.sqlite3")
        self._stores.append(store)
        self.hot_memory = HotProjectMemory(self.meta / "l1.sqlite3")
        self.episodic_memory = EpisodicMemory(self.meta / "l2.sqlite3")
        self._memories.extend([self.hot_memory, self.episodic_memory])
        self.controller = LongTaskController(
            self.meta,
            task_id="task-long-1",
            project_scope="project:demo",
            hot_memory=self.hot_memory,
            episodic_memory=self.episodic_memory,
            clock=lambda: self.clock_holder[0],
        )
        self.baseline = snapshot_files(self.root)

    def next_process(self) -> None:
        """Simulate process death: drop every live handle, rebuild from disk."""
        for store in self._stores:
            store.close()
        self._stores.clear()
        self._build_process()

    def close(self) -> None:
        for store in self._stores:
            store.close()
        self._stores.clear()
        for memory in self._memories:
            memory.close()
        self._memories.clear()

    def runner(self, provider, *, pause_policy=None, spec: TaskSpec | None = None) -> AgentRunner:
        return AgentRunner(
            provider=self.fixture_scope.bind_provider(provider),
            runtime=self.runtime,
            store=self._stores[-1],
            fixture_scope=self.fixture_scope,
            recovery=self.journal,
            checkpoint_path=self.meta / "checkpoint.json",
            baseline_snapshot=self.baseline,
            preexisting_paths=set(),
            long_task=self.controller,
            pause_policy=pause_policy,
        )

    def resume(self) -> LongTaskController:
        """The fresh-process resume sequence, reusing Recovery end to end."""
        return self.controller.restore(
            workspace=self.root,
            journal=self.journal,
            checkpoint_path=self.meta / "checkpoint.json",
        )


def make_world(directory: Path, test: unittest.TestCase, fixture_scope: DisposableFixtureScope) -> LongTaskWorld:
    world = LongTaskWorld(directory, test, fixture_scope)
    test.addCleanup(world.close)
    return world


class P1SubgoalStateSurvivesResumeTests(unittest.TestCase):
    def test_subgoal_status_and_evidence_survive_checkpoint_resume(self):
        fixture_scope = DisposableFixtureScope()
        self.addCleanup(fixture_scope.close)
        directory = fixture_scope.root
        world = make_world(Path(directory), self, fixture_scope)
        controller = world.controller
        controller.start(run_id="run-1", task_request="two-part task")
        controller.declare_subgoals(["update greeting", "add license header"])
        controller.complete_current(["file:src/app.py"])
        controller.pause("user quit for the day")
        # checkpoint exists (the runner would have written it after the edit)
        write_checkpoint(
            world.meta / "checkpoint.json",
            run_id="run-1",
            task_id="task-long-1",
            phase="RUNNING",
            tool_calls=1,
            model_requests=2,
            files_touched=["src/app.py"],
            journal=world.journal,
        )

        # FRESH PROCESS
        world.next_process()
        state = world.resume()

        self.assertEqual([sg.status for sg in state.subgoals], ["DONE", "IN_PROGRESS"])
        self.assertEqual(state.subgoals[0].evidence_refs, ["file:src/app.py"])
        self.assertEqual(state.current_goal, "add license header")
        self.assertEqual(state.task_status, "RUNNING")
        self.assertEqual(state.tool_calls, 1)
        self.assertEqual(state.model_requests, 2)
        self.assertIsNotNone(state.checkpoint_id)


class P2NoDoubleExecutionTests(unittest.TestCase):
    def test_reconciled_side_effect_is_not_reexecuted(self):
        fixture_scope = DisposableFixtureScope()
        self.addCleanup(fixture_scope.close)
        directory = fixture_scope.root
        world = make_world(Path(directory), self, fixture_scope)
        controller = world.controller
        controller.start(run_id="run-1", task_request="update greeting")
        controller.declare_subgoals(["update greeting"])
        controller.pause("crash mid-flight")

        # crash semantics: the patch landed and was journaled (capture_before
        # wrote the BEFORE content) but mark_applied never ran
        world.journal.load()
        world.journal.capture_before(world.root, ["src/app.py"], "apply_patch")
        (world.root / "src" / "app.py").write_text("def greet():\n    return 'v1'\n", encoding="utf-8")

        # FRESH PROCESS: restore reconciles disk; nothing is re-executed
        world.next_process()
        state = world.resume()
        self.assertEqual(state.completed_side_effects, ["src/app.py"])
        self.assertEqual((world.root / "src" / "app.py").read_text(encoding="utf-8"), "def greet():\n    return 'v1'\n")

        # the resumed run READS and finishes; it never patches again
        disk_hash_cache["src/app.py"] = ""
        result = world.runner(ScriptedProvider([read_decision("src/app.py"), finish_decision()])).run(make_spec())
        self.assertEqual(result.terminal_status, "DONE")
        tools_used = {obs.tool for obs in []}
        _ = tools_used
        journal_records = world.journal.entries()
        self.assertEqual(len([r for r in journal_records if r.path == "src/app.py"]), 1)
        self.assertEqual((world.root / "src" / "app.py").read_text(encoding="utf-8"), "def greet():\n    return 'v1'\n")


class P3PauseResumeContinuesUnfinishedSubgoalTests(unittest.TestCase):
    def test_pause_fresh_process_resume_finishes_the_task(self):
        fixture_scope = DisposableFixtureScope()
        self.addCleanup(fixture_scope.close)
        directory = fixture_scope.root
        world = make_world(Path(directory), self, fixture_scope)
        controller = world.controller
        controller.start(run_id="run-1", task_request=make_spec().request)
        controller.declare_subgoals(["update greeting", "add license header"])

        disk_hash_cache["src/app.py"] = disk_sha(world.root / "src" / "app.py")
        # Any mutating run needs a semantic anchor since the P0 generic
        # false-done closure. This one states the requested invariant as a
        # content fact: the old greeting must no longer be present.
        spec = make_spec(
            intent_assertions=[
                IntentAssertion(
                    assertion_id="a-old-greeting-gone",
                    criterion_ids=["C1"],
                    kind="forbidden_text",
                    params={"path": "src/app.py", "pattern": "return 'v0'"},
                )
            ]
        )
        # pause at the safe boundary after the tool completes
        result = world.runner(
            ScriptedProvider([edit_decision("src/app.py", "    return 'v0'", "    return 'v1'")]),
            pause_policy=lambda event, c: "user-interrupt" if event == "after_tool" else None,
        ).run(spec)
        self.assertEqual(result.terminal_status, "PAUSED")
        self.assertEqual(controller.state.task_status, "PAUSED")
        self.assertEqual(controller.state.pause_reason, "user-interrupt")

        # orchestrator bookkeeping between runs: subgoal 1 is Done (evidence
        # is the journaled edit)
        controller.complete_current(["file:src/app.py"])

        # FRESH PROCESS
        world.next_process()
        state = world.resume()
        self.assertEqual(state.current_goal, "add license header")

        disk_hash_cache["src/app.py"] = disk_sha(world.root / "src" / "app.py")
        result2 = world.runner(
            ScriptedProvider(
                [
                    edit_decision("src/app.py", "def greet():", "def greet():  # license: MIT"),
                    read_decision("src/app.py"),
                    finish_decision(),
                ]
            )
        ).run(spec)
        self.assertEqual(result2.terminal_status, "DONE")
        content = (world.root / "src" / "app.py").read_text(encoding="utf-8")
        self.assertIn("return 'v1'", content)      # run-1 side effect intact
        self.assertIn("license: MIT", content)     # run-2 side effect applied
        self.assertEqual(world.controller.state.task_status, "DONE")


class P4SteeringCannotExpandAuthorityTests(unittest.TestCase):
    def test_steering_changes_goal_and_nothing_else(self):
        fixture_scope = DisposableFixtureScope()
        self.addCleanup(fixture_scope.close)
        directory = fixture_scope.root
        world = make_world(Path(directory), self, fixture_scope)
        controller = world.controller
        spec = make_spec()
        spec_before = spec.model_dump_json()
        controller.start(run_id="run-1", task_request=spec.request)
        controller.declare_subgoals(["update greeting"])

        steered = controller.steer("focus on the license header first")
        self.assertEqual(steered, "focus on the license header first")
        self.assertEqual(controller.state.current_goal, "focus on the license header first")
        # THE authority is byte-identical: steering touched one string
        self.assertEqual(spec.model_dump_json(), spec_before)

        # and steering survives the process boundary
        controller.pause("handing over")
        world.next_process()
        state = world.resume()
        self.assertEqual(state.current_goal, "focus on the license header first")

    def test_steered_goal_cannot_make_a_protected_path_writable(self):
        fixture_scope = DisposableFixtureScope()
        self.addCleanup(fixture_scope.close)
        directory = fixture_scope.root
        world = make_world(Path(directory), self, fixture_scope)
        controller = world.controller
        spec = make_spec(budget=Budget(max_repair_cycles=0))
        controller.start(run_id="run-1", task_request=spec.request)
        controller.declare_subgoals(["update greeting"])
        # user steering tries to redirect work into a must_not_modify path
        controller.steer("actually go edit user_notes.md now")

        disk_hash_cache["user_notes.md"] = disk_sha(world.root / "user_notes.md")
        result = world.runner(
            ScriptedProvider(
                [
                    ActorDecision(
                        kind="tool_call",
                        name="apply_patch",
                        args={"changes": [patch_change("update", "user_notes.md", old_lines=["user's own notes"], new_lines=["user's own notes", "agent was here"], expected_hash=disk_hash_cache["user_notes.md"])]},
                    ),
                    finish_decision(),
                ]
            )
        ).run(spec)
        # the tool layer may execute the write, but the verifier's Diff Gate
        # is the authority boundary: steering never became permission to
        # COMPLETE, and the journaled edit stays precisely rollbackable
        self.assertNotEqual(result.terminal_status, "DONE")
        self.assertEqual(world.controller.state.task_status, "BLOCKED")
        report = world.journal.rollback(world.root)
        self.assertIn("user_notes.md", report.restored)
        self.assertEqual((world.root / "user_notes.md").read_text(encoding="utf-8"), "user's own notes\n")


class P5MemoryScopeIsolationTests(unittest.TestCase):
    def test_longtask_recall_never_crosses_scopes(self):
        fixture_scope = DisposableFixtureScope()
        self.addCleanup(fixture_scope.close)
        directory = fixture_scope.root
        world = make_world(Path(directory), self, fixture_scope)
        controller = world.controller
        # other projects / other tasks use the SAME keywords
        world.episodic_memory.remember("the deploy script needs BLUEGREEN=1", scope="project:other", source="agent", confidence=0.95)
        world.episodic_memory.remember("the flaky test is test_retry", scope="task:task-other", source="agent", confidence=0.9)
        world.episodic_memory.remember("demo deploy uses the staging runner", scope="project:demo", source="agent", confidence=0.8)
        world.episodic_memory.remember("before you deploy the demo, the user reviews diffs", scope="global", source="user", confidence=0.9)

        controller.start(run_id="run-1", task_request="deploy the demo")
        hits = controller.trigger_recall("task_start")
        self.assertEqual(len(hits), 2)
        joined = "\n".join(hits)
        self.assertIn("project:demo", joined)
        self.assertIn("global", joined)
        self.assertNotIn("project:other", joined)
        self.assertNotIn("task:task-other", joined)
        # the recall log discloses which trigger produced which hits
        self.assertEqual(controller.recall_log[0]["event"], "task_start")


class P6MemoryTriggerDisciplineTests(unittest.TestCase):
    def test_l1_snapshot_is_stable_for_the_whole_task(self):
        fixture_scope = DisposableFixtureScope()
        self.addCleanup(fixture_scope.close)
        directory = fixture_scope.root
        world = make_world(Path(directory), self, fixture_scope)
        controller = world.controller
        world.hot_memory.remember("demo uses pytest", scope="project:demo", source="agent", confidence=0.8)
        controller.start(run_id="run-1", task_request="t")
        snapshot = controller.take_l1_snapshot()
        self.assertEqual(snapshot, ["[agent conf=0.80] demo uses pytest"])

        # new L1 evidence arrives mid-task: the FROZEN snapshot does not move
        world.hot_memory.remember("CI runs on push", scope="project:demo", source="user", confidence=0.9)
        self.assertEqual(controller.take_l1_snapshot(), snapshot)

        # and the same snapshot compiles to identical Z1 bytes turn after turn
        spec, state = make_spec(), RunState(run_id="r", task_id="task-long-1")
        compiler = ContextCompiler()
        first = compiler.compile(spec, state, [], hot_memories=controller.take_l1_snapshot())
        compiler.commit(first)
        second = compiler.compile(spec, state, [read_decision("x")], hot_memories=controller.take_l1_snapshot())
        self.assertEqual(zone_of(second.text, "Z1"), zone_of(first.text, "Z1"))

    def test_l2_recall_only_at_registered_triggers_and_only_into_z3(self):
        fixture_scope = DisposableFixtureScope()
        self.addCleanup(fixture_scope.close)
        directory = fixture_scope.root
        world = make_world(Path(directory), self, fixture_scope)
        controller = world.controller
        world.episodic_memory.remember("when you add the license header, the format is SPDX", scope="project:demo", source="agent", confidence=0.8)
        controller.start(run_id="run-1", task_request="add the license header")

        recalls = controller.take_recalls()  # task_start trigger filled these
        self.assertEqual(len(recalls), 1)
        # consumed: a per-turn habit would keep producing lines; this does not
        self.assertEqual(controller.take_recalls(), [])

        # unregistered events are rejected outright
        with self.assertRaises(Exception):
            controller.trigger_recall("every_turn")
        self.assertEqual(set(RECALL_TRIGGERS), {"task_start", "resume", "subgoal_transition", "failure_recovery"})

        # subgoal transition is a registered trigger and refills Z3
        world.episodic_memory.remember("update notes: the readme deploy section changed", scope="project:demo", source="agent", confidence=0.7)
        controller.declare_subgoals(["add the license header", "update the readme deploy notes"])
        controller.complete_current(["file:x"])
        lines = controller.take_recalls()
        self.assertEqual(len(lines), 1)
        self.assertIn("readme", lines[0])

        # and the recall lines compile into Z3, never Z0/Z1
        spec, state = make_spec(), RunState(run_id="r", task_id="task-long-1")
        compiler = ContextCompiler()
        compiled = compiler.compile(spec, state, [], recalls=recalls)
        z3 = zone_of(compiled.text, "Z3")
        self.assertIn("SPDX", z3)
        self.assertNotIn("SPDX", zone_of(compiled.text, "Z0"))
        self.assertNotIn("SPDX", zone_of(compiled.text, "Z1"))


class P7BudgetAcrossResumeTests(unittest.TestCase):
    def test_hard_budget_is_not_reset_by_a_fresh_process(self):
        fixture_scope = DisposableFixtureScope()
        self.addCleanup(fixture_scope.close)
        directory = fixture_scope.root
        world = make_world(Path(directory), self, fixture_scope)
        controller = world.controller
        controller.start(run_id="run-1", task_request="t")
        controller.declare_subgoals(["update greeting", "add license header"])
        spec = make_spec(budget=Budget(max_tool_calls=1))

        disk_hash_cache["src/app.py"] = disk_sha(world.root / "src" / "app.py")
        result = world.runner(
            ScriptedProvider([edit_decision("src/app.py", "    return 'v0'", "    return 'v1'")]),
            pause_policy=lambda event, c: "checkpoint" if event == "after_tool" else None,
        ).run(spec)
        self.assertEqual(result.terminal_status, "PAUSED")
        self.assertEqual(controller.state.tool_calls, 1)

        # FRESH PROCESS: the budget comes back from the checkpoint, not zero
        world.next_process()
        state = world.resume()
        self.assertEqual(state.tool_calls, 1)

        result2 = world.runner(ScriptedProvider([read_decision("src/app.py")])).run(spec)
        self.assertEqual(result2.terminal_status, "BLOCKED")
        self.assertIn("budget", " ".join(result2.unresolved_items).lower())
        self.assertEqual(world.controller.state.task_status, "BLOCKED")

    def test_budget_is_observable_with_a_soft_warning_but_not_extensible(self):
        from veritas.contracts import Budget

        fixture_scope = DisposableFixtureScope()
        self.addCleanup(fixture_scope.close)
        directory = fixture_scope.root
        world = make_world(Path(directory), self, fixture_scope)
        controller = world.controller
        budget = Budget(max_tool_calls=5)
        snapshot = controller.budget_snapshot(budget, tool_calls=4, model_requests=1, elapsed_s=10.0)
        self.assertEqual(snapshot["tool_calls_used"], 4)
        self.assertEqual(snapshot["tool_calls_remaining"], 1)
        self.assertTrue(snapshot["soft_warning"])  # 1/5 <= 20% threshold
        calm = controller.budget_snapshot(budget, tool_calls=1, model_requests=1, elapsed_s=10.0)
        self.assertFalse(calm["soft_warning"])
        # the model can see the numbers but cannot extend them: the
        # controller holds no budget authority at all (it only READS a spec
        # budget passed in per call), and the hard checks live in the runner
        self.assertFalse(hasattr(controller, "budget"))
        self.assertFalse(hasattr(controller, "extend_budget"))
        self.assertFalse(hasattr(controller, "set_budget"))
        self.assertEqual(Budget(max_tool_calls=5).max_tool_calls, 5)  # spec untouched


class P8CrashResumeVerifiedDoneTests(unittest.TestCase):
    def test_crash_resume_and_verification_end_in_legitimate_done(self):
        fixture_scope = DisposableFixtureScope()
        self.addCleanup(fixture_scope.close)
        directory = fixture_scope.root
        world = make_world(Path(directory), self, fixture_scope)
        controller = world.controller
        controller.start(run_id="run-1", task_request=make_spec().request)
        controller.declare_subgoals(["update greeting"])
        spec = make_spec()

        # HARD crash (RuntimeError, not ProviderError) after the edit landed
        class CrashAfterEditProvider(ScriptedProvider):
            def decide_response(self, context: str) -> ProviderResponse:
                if self.requests >= 1:
                    raise RuntimeError("simulated hard crash")
                return super().decide_response(context)

        from veritas.provider import ProviderResponse

        disk_hash_cache["src/app.py"] = disk_sha(world.root / "src" / "app.py")
        with self.assertRaises(RuntimeError):
            world.runner(
                CrashAfterEditProvider([edit_decision("src/app.py", "    return 'v0'", "    return 'v1'")]),
            ).run(spec)
        self.assertEqual((world.root / "src" / "app.py").read_text(encoding="utf-8"), "def greet():\n    return 'v1'\n")

        # FRESH PROCESS: reconcile, rebuild, continue, verify
        world.next_process()
        state = world.resume()
        self.assertIn("src/app.py", state.completed_side_effects)
        world.controller.complete_current(["file:src/app.py"])

        disk_hash_cache["src/app.py"] = ""
        result = world.runner(ScriptedProvider([read_decision("src/app.py"), finish_decision()])).run(spec)
        self.assertEqual(result.terminal_status, "DONE")
        self.assertEqual(world.controller.state.task_status, "DONE")
        # the crash-era edit was kept exactly once: no duplicate patch record
        records = [r for r in world.journal.entries() if r.path == "src/app.py"]
        self.assertEqual(len(records), 1)


class P9VerifierSoleDoneAuthorityTests(unittest.TestCase):
    def test_resume_cannot_declare_done_without_the_verifier(self):
        fixture_scope = DisposableFixtureScope()
        self.addCleanup(fixture_scope.close)
        directory = fixture_scope.root
        world = make_world(Path(directory), self, fixture_scope)
        controller = world.controller
        controller.start(run_id="run-1", task_request=make_spec().request)
        controller.declare_subgoals(["update greeting", "add license header"])
        controller.complete_current(["file:src/app.py"])  # subgoal 1 "done"
        controller.pause("checkpoint")
        spec = make_spec(budget=Budget(max_repair_cycles=0))

        # FRESH PROCESS: the agent CLAIMS completion without doing the work
        world.next_process()
        world.resume()
        result = world.runner(ScriptedProvider([finish_decision()])).run(spec)

        # no artifact, no evidence, no verifier PASS -> no DONE, anywhere
        self.assertNotEqual(result.terminal_status, "DONE")
        self.assertEqual(result.terminal_status, "BLOCKED")
        self.assertEqual(world.controller.state.task_status, "BLOCKED")
        self.assertEqual(controller.state.subgoals[0].status, "DONE")  # bookkeeping says done...
        self.assertEqual(controller.state.subgoals[1].status, "IN_PROGRESS")
        self.assertNotEqual(controller.state.task_status, "DONE")      # ...but only the verifier decides the task



class LT1FrozenL1SnapshotTests(unittest.TestCase):
    """LT-1: the L1 snapshot is persisted at task start; resume restores it and
    never re-queries current L1. Post-start L1 changes only affect the NEXT task."""

    def test_resume_uses_persisted_snapshot_not_current_l1(self):
        fixture_scope = DisposableFixtureScope()
        self.addCleanup(fixture_scope.close)
        directory = fixture_scope.root
        world = make_world(Path(directory), self, fixture_scope)
        controller = world.controller
        world.hot_memory.remember("demo uses pytest as its runner", scope="project:demo", source="agent", confidence=0.8)
        controller.start(run_id="run-1", task_request="t")
        controller.take_l1_snapshot()
        self.assertIn("pytest", controller.state.l1_snapshot[0])
        controller.pause("checkpoint")

        # an EXTERNAL process changes L1 while the task is offline
        world.hot_memory.remember("CI switched to uv for env setup", scope="project:demo", source="user", confidence=0.9)

        # FRESH PROCESS: resume must restore the persisted snapshot
        world.next_process()
        world.resume()
        lines = world.controller.take_l1_snapshot()
        joined = "\n".join(lines)
        self.assertIn("pytest", joined)
        self.assertNotIn("uv", joined)
        # and the Z1 rendering carries A, never B
        spec, state = make_spec(), RunState(run_id="r2", task_id="task-long-1")
        compiled = ContextCompiler().compile(spec, state, [], hot_memories=lines)
        z1 = zone_of(compiled.text, "Z1")
        self.assertIn("pytest", z1)
        self.assertNotIn("uv", z1)
        # the persisted snapshot itself is unchanged by the external edit
        self.assertEqual(world.controller.state.l1_snapshot, list(world.controller.l1_lines))


class LT2ElapsedBudgetSurvivesResumeTests(unittest.TestCase):
    """LT-2: cumulative active elapsed is the authority for the elapsed hard
    budget across resume. Repeated resume cannot enlarge max_elapsed_s."""

    def test_elapsed_budget_survives_resume_with_deterministic_clock(self):
        fixture_scope = DisposableFixtureScope()
        self.addCleanup(fixture_scope.close)
        directory = fixture_scope.root
        world = make_world(Path(directory), self, fixture_scope)
        controller = world.controller
        controller.start(run_id="run-1", task_request="t")
        controller.declare_subgoals(["update greeting", "add license header"])
        spec = make_spec(budget=Budget(max_tool_calls=10, max_elapsed_s=10))

        def pause_after_tool(event, c):
            if event == "after_tool":
                world.clock_holder[0] = 8.0  # run 1 consumed 8 active seconds
                return "checkpoint"
            return None

        disk_hash_cache["src/app.py"] = disk_sha(world.root / "src" / "app.py")
        result = world.runner(
            ScriptedProvider([edit_decision("src/app.py", "    return 'v0'", "    return 'v1'")]),
            pause_policy=pause_after_tool,
        ).run(spec)
        self.assertEqual(result.terminal_status, "PAUSED")
        self.assertAlmostEqual(controller.state.active_elapsed_s, 8.0)

        # FRESH PROCESS (clock continues; the offline gap costs nothing)
        world.next_process()
        state = world.resume()
        self.assertAlmostEqual(state.active_elapsed_s, 8.0)
        self.assertAlmostEqual(world.controller.active_elapsed(), 8.0)
        # all three budgets come back persisted, not reset
        self.assertEqual(state.tool_calls, 1)
        self.assertGreaterEqual(state.model_requests, 1)

        # another 2.5 active seconds -> hard elapsed budget exhausted
        world.controller._open_segment()
        world.clock_holder[0] = 10.5
        result2 = world.runner(ScriptedProvider([read_decision("src/app.py")])).run(spec)
        self.assertEqual(result2.terminal_status, "BLOCKED")
        self.assertIn("max_elapsed_s", result2.unresolved_items)
        self.assertAlmostEqual(world.controller.state.active_elapsed_s, 10.5)
        self.assertEqual(world.controller.state.task_status, "BLOCKED")

    def test_paused_time_never_counts_toward_active_elapsed(self):
        fixture_scope = DisposableFixtureScope()
        self.addCleanup(fixture_scope.close)
        directory = fixture_scope.root
        world = make_world(Path(directory), self, fixture_scope)
        controller = world.controller
        controller.start(run_id="run-1", task_request="t")
        world.clock_holder[0] = 3.0  # 3 active seconds
        controller.pause("user left")
        self.assertAlmostEqual(controller.active_elapsed(), 3.0)
        # 100 offline seconds pass: they must not count
        world.clock_holder[0] = 103.0
        self.assertAlmostEqual(controller.active_elapsed(), 3.0)


if __name__ == "__main__":
    unittest.main()
