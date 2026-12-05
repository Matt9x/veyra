"""ADR-0040 P4-A items 2 and 6 -- a run may only finish while its authority is current.

A' (the accepted ruling) has two halves, and both are about *time*, not vocabulary:

* an acceptance takes effect for a **new** run, and
* the run that was already in flight must lose its claim to canonical DONE.

ADR-0036 cannot do the second half on its own: admissibility compares an evidence
record's ``spec_version`` against the *running* context's, so an old run's own proof is
always version-consistent with itself. What closes it is a comparison of the digest the
run bound at admission against the digest of the authority that is current right now --
checked before verification and, decisively, immediately before ``state.finish()``.

The race is the interesting part: a verdict can be durable while the name it was
measured against is already gone.
"""

from __future__ import annotations

import pytest

import json
import tempfile
import unittest
from pathlib import Path

from veritas.contracts import TaskSpec
from veritas.dailydriver import VeritasApp
from veritas.longtask import LongTaskController
from veritas.runner import AgentRunner, _spec_digest

from tests.adr0040_harness import Harness, ScriptedActor, make_spec

SUPERSEDING = "sha256:a-new-authority"

class BaselineSanityTests(unittest.TestCase):
    def test_a_run_with_no_authority_reader_still_reaches_done(self) -> None:
        """The guard must not change the behavior of a run nobody gave an authority to."""
        with tempfile.TemporaryDirectory() as tmp:
            result, _spec = Harness().run(tmp)
        self.assertEqual(result.terminal_status, "DONE")
        self.assertFalse(result.false_done)


class AuthorityMustBeCurrentAtFinishTests(unittest.TestCase):
    """P4-A item 2: ``_spec_digest`` is compared, not merely recorded."""

    def test_a_run_whose_authority_was_replaced_must_not_finish(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result, _spec = Harness().run(tmp, reader=lambda task_id: SUPERSEDING)
        self.assertEqual(result.terminal_status, "PAUSED", "a replaced name cannot be settled against")
        self.assertIsNot(result.verified_success, True)
        self.assertFalse(result.agent_done)

    def test_a_run_whose_authority_is_current_still_finishes(self) -> None:
        """Reverse control: the guard must discriminate, never refuse everything."""
        with tempfile.TemporaryDirectory() as tmp:
            result, _spec = Harness().run(tmp, reader=lambda task_id: _spec_digest(make_spec(tmp)))
        self.assertEqual(result.terminal_status, "DONE")

    def test_the_value_compared_is_the_digest_bound_at_admission(self) -> None:
        """Otherwise "compared" could mean comparing a constant with itself.

        The reader is handed nothing but the task id, and returning the digest of the
        spec the run was admitted under is enough to reach DONE -- so the value being
        matched against is that bound digest. The negative half lives in
        ``test_a_run_whose_authority_was_replaced_must_not_finish``.
        """
        seen: list[str] = []

        def reader(task_id: str) -> str:
            seen.append(task_id)
            return _spec_digest(make_spec(tmp))

        with tempfile.TemporaryDirectory() as tmp:
            result, spec = Harness().run(tmp, reader=reader)
        self.assertEqual(result.terminal_status, "DONE")
        self.assertTrue(seen, "the reader was never consulted, so nothing is being compared")
        self.assertEqual(set(seen), {spec.task_id})


class RaceWindowTests(unittest.TestCase):
    """P4-A item 6 (NC16): the check must hold at the instant finish takes effect."""

    def test_an_acceptance_landing_between_the_check_and_finish_still_blocks_done(self) -> None:
        calls = {"n": 0}

        def reader(task_id: str) -> str:
            calls["n"] += 1
            # first read: still the name the run bound. every read after that: a valid
            # acceptance has moved the authority, which is exactly the window in question.
            return _spec_digest(make_spec(tmp)) if calls["n"] <= 1 else SUPERSEDING

        with tempfile.TemporaryDirectory() as tmp:
            result, _spec = Harness().run(tmp, reader=reader)
        self.assertGreaterEqual(calls["n"], 2, "authority must be read again immediately before finish")
        self.assertEqual(result.terminal_status, "PAUSED")
        self.assertIsNot(result.verified_success, True)

    def test_removing_the_recheck_would_have_let_the_stale_run_finish(self) -> None:
        """The control's own control: this is DONE without the adjacent re-check.

        If this ever stops being reachable, NC16 has quietly become a tautology --
        which is the class of guard this repository refuses to keep.
        """
        original = AgentRunner._authority_is_current

        calls = {"n": 0}

        def reader(task_id: str) -> str:
            calls["n"] += 1
            return _spec_digest(make_spec(tmp)) if calls["n"] <= 1 else SUPERSEDING

        def always_accepts(self, task_id: str, bound_digest: str) -> bool:
            # the standard reverse control for this repository: make the validator
            # always accept, and the guard's own test must go red.
            return True

        AgentRunner._authority_is_current = always_accepts
        self.addCleanup(setattr, AgentRunner, "_authority_is_current", original)
        with tempfile.TemporaryDirectory() as tmp:
            result, _spec = Harness().run(tmp, reader=reader)
        self.assertEqual(result.terminal_status, "DONE", "the re-check, not the test, is what blocks the stale finish")


class MachineReadableReasonTests(unittest.TestCase):
    """Q1: the difference from an ordinary pause must be data, not prose."""

    def test_the_reason_names_both_the_bound_and_the_current_authority(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result, spec = Harness().run(tmp, reader=lambda task_id: SUPERSEDING)
        tokens = [item for item in result.unresolved_items if item.startswith("spec-superseded:")]
        self.assertEqual(len(tokens), 1, result.unresolved_items)
        bound, _, current = tokens[0].split(":", 1)[1].partition("!=")
        self.assertEqual(bound, _spec_digest(spec))
        self.assertEqual(current, SUPERSEDING)

    def test_a_long_task_records_the_fixed_pause_token(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            controller = LongTaskController(root / "meta", task_id="task-supersede", project_scope=str(root))
            controller.start(run_id="run-seed", task_request="prove you can read the repo")
            result, _spec = Harness().run(tmp, reader=lambda task_id: SUPERSEDING, long_task=controller)
        self.assertEqual(result.terminal_status, "PAUSED")
        self.assertEqual(controller.state.pause_reason, "SPEC_SUPERSEDED")
        self.assertEqual(controller.state.task_status, "PAUSED")

    def test_an_ordinary_pause_does_not_carry_the_supersede_token(self) -> None:
        """Two different causes must not be distinguished by a reader's interpretation."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            controller = LongTaskController(root / "meta", task_id="task-supersede", project_scope=str(root))
            controller.start(run_id="run-seed", task_request="prove you can read the repo")
            controller.pause("user pressed pause")
            self.assertEqual(controller.state.pause_reason, "user pressed pause")
            self.assertNotEqual(controller.state.pause_reason, "SPEC_SUPERSEDED")


class ProductWiringTests(unittest.TestCase):
    """A guard nobody wired only protects the tests."""

    def _app(self, root: Path) -> VeritasApp:
        repo = root / "repo"
        (repo / "src").mkdir(parents=True)
        (repo / "README.md").write_text("demo\n", encoding="utf-8")
        return VeritasApp(repo, provider_factory=ScriptedActor, meta_root=root / "meta")

    @pytest.mark.legacy
    def test_the_product_path_still_reaches_done_with_the_guard_wired(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app = self._app(Path(tmp))
            try:
                result = app.run_task("read the readme", allowed_paths=["src"])
            finally:
                app.close()
        self.assertEqual(result.terminal_status, "DONE")

    @pytest.mark.legacy
    def test_the_driver_reads_authority_from_the_persisted_spec(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app = self._app(Path(tmp))
            try:
                result = app.run_task("read the readme", allowed_paths=["src"])
                self.assertEqual(result.terminal_status, "DONE")
                persisted = TaskSpec.model_validate(app._task_meta(result.task_id)["spec"])
                self.assertEqual(app._authority_digest(result.task_id), _spec_digest(persisted))
            finally:
                app.close()

    @pytest.mark.legacy
    def test_editing_the_persisted_spec_moves_the_current_authority(self) -> None:
        """What P4-B will do with an acceptance event, the file already does today."""
        with tempfile.TemporaryDirectory() as tmp:
            app = self._app(Path(tmp))
            try:
                result = app.run_task("read the readme", allowed_paths=["src"])
                self.assertEqual(result.terminal_status, "DONE")
                before = app._authority_digest(result.task_id)
                meta = next((Path(tmp) / "meta").rglob("task.json"))
                payload = json.loads(meta.read_text(encoding="utf-8"))
                payload["spec"]["success_conditions"][0]["description"] = "a different meaning of done"
                meta.write_text(json.dumps(payload), encoding="utf-8")
                after = app._authority_digest(result.task_id)
            finally:
                app.close()
        self.assertNotEqual(before, after, "the driver's reader is not watching the durable spec")


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
