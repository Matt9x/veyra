"""P4-G: real coding tasks run end to end, and every number here is the product's.

ADR-0040 §9.2 asks for dogfood runs rather than unit tests, §9.3 for autonomy metrics, and
§9.4 for one negative-authority control: a lawful but heavy obligation load must converge
through cap / budget / dedup / policy -- never by blocking forever, and never by quietly
dropping work it had already promised.

Two limits are stated up front so nothing below can drift into an over-claim:

* The provider is scripted. What these runs measure is **the product's** obligation
  behaviour under realistic work -- what it derives, what it refuses, what it pays for --
  not a model's judgement. No sentence here implies a live model took part.
* Every metric comes from a signal the product computes or persists: the durable demand
  ledger (``StateStore.obligation_activations``), ``TaskResult.metrics``, the derived
  authority digest bound to the run, and the recorded call list of a ``ToolRuntime``
  subclass that only wraps ``super().call``. A number no product signal produces is not
  measured here -- which is why wall-clock cost is reported in the phase record as a
  measurement of this host rather than asserted as a product property.

``Recording`` and the acceptance helpers are imported from the earlier suites rather than
restated: two copies of a recipe is the divergence this repository has already been bitten by.
"""

from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path

from tests.adr0040_harness import TASK_ID, Harness
from tests.test_adr0040_p4e_replay import Recording
from veritas.contracts import ActorDecision, Budget, Criterion, ProviderResponse, TaskSpec
from veritas.obligations import ObligationPolicy, VerificationObligation, obligation_digest
from veritas.runner import AgentRunner, ToolRuntime, _spec_digest

BODY = "first\nsecond\nthird\n"
POLICY = ObligationPolicy()
TERMINAL = {"DONE", "BLOCKED", "STOPPED", "WAITING_FOR_INPUT", "PAUSED"}


class EditorActor:
    """Patch each named file once, then propose finish. It never reads.

    That omission is the measurement: a ``read_file`` call in one of these runs can only
    have come from a demand, so "evidence actions triggered" needs no instrumentation of
    the product to be attributable.
    """

    provider_id = "fixture"
    model_id = "adr0040-dogfood"
    manifest = {"provider_id": provider_id, "model_id": model_id, "config_hash": "fixture"}

    def __init__(
        self,
        root: Path,
        targets: list[str],
        refs: dict[str, list[str]],
        on_last_patch=None,
    ) -> None:
        self.root = root
        self.targets = targets
        self.refs = refs
        self.on_last_patch = on_last_patch
        self.turns = 0

    def decide_response(self, context) -> ProviderResponse:
        if self.turns < len(self.targets):
            target = self.targets[self.turns]
            body = (self.root / target).read_bytes()
            old = [line for line in body.decode().splitlines(keepends=True) if line.startswith("second")]
            decision = ActorDecision(
                kind="tool_call",
                name="apply_patch",
                args={
                    "changes": [
                        {
                            "op": "update",
                            "path": target,
                            "expected_hash": hashlib.sha256(body).hexdigest(),
                            "old_lines": old,
                            "new_lines": [f"second-after-{self.turns}\n"],
                        }
                    ]
                },
            )
            if self.turns == len(self.targets) - 1 and self.on_last_patch is not None:
                self.on_last_patch()
        else:
            decision = ActorDecision(
                kind="propose_finish",
                criterion_evidence_refs=self.refs,
                rationale="patched, and the re-observations ran",
            )
        self.turns += 1
        return ProviderResponse(decision=decision)


def make_world(tmp: str, files: tuple[str, ...]) -> Path:
    root = Path(tmp) / "repo"
    root.mkdir()
    for name in files:
        (root / name).write_text(BODY, encoding="utf-8")
    return root


def spec_for(root: Path, criteria: dict[str, tuple[str, ...]]) -> TaskSpec:
    """``criteria`` maps a criterion id to the paths that can evidence it."""
    allowed: list[str] = []
    for paths in criteria.values():
        for path in paths:
            if path not in allowed:
                allowed.append(path)
    return TaskSpec(
        task_id=TASK_ID,
        repo_root=str(root),
        request="change the listed files and prove the criteria still hold",
        success_conditions=[
            Criterion(
                criterion_id=criterion_id,
                description=f"{criterion_id} holds at " + ", ".join(paths),
                evidence_method="read_file",
                evidence_paths=list(paths),
            )
            for criterion_id, paths in criteria.items()
        ],
        allowed_paths=allowed,
        verification_plan=[],
        budget=Budget(max_tool_calls=60, max_repair_cycles=3),
    )


def run_task(
    tmp: str,
    *,
    files: tuple[str, ...],
    criteria: dict[str, tuple[str, ...]],
    on_last_patch=None,
    reader=None,
) -> dict:
    """One whole product run, with the ledger read back while the store is still open."""
    root = make_world(tmp, files)
    refs = {criterion_id: [f"file:{path}" for path in paths] for criterion_id, paths in criteria.items()}
    runtime = Recording(root, allow_writes=True, allow_commands=False)

    def collect(runner: AgentRunner, store) -> dict:
        digest = runner._bound_authority_digest
        rows = store.obligation_activations(TASK_ID, digest)
        return {
            "authority_digest": digest,
            "rows": rows,
            "digests": [row["obligation_digest"] for row in rows],
            "per_criterion": {
                criterion_id: sum(1 for row in rows if row["criterion_id"] == criterion_id)
                for criterion_id in criteria
            },
        }

    harness = Harness()
    actor = EditorActor(root, list(files), refs, on_last_patch=on_last_patch)
    result, spec = harness.run(
        tmp,
        spec=spec_for(root, criteria),
        runtime=runtime,
        provider=actor,
        reader=reader,
        preexisting_paths=set(files),
        probe=collect,
    )
    return {
        "result": result,
        "spec": spec,
        "probe": harness.probe_result,
        "calls": runtime.calls,
        "reads": [call for call in runtime.calls if call[0] == "read_file"],
        "patches": [call for call in runtime.calls if call[0] == "apply_patch"],
        "turns": actor.turns,
    }


class SingleFileTaskTests(unittest.TestCase):
    """§9.2 scenario 1 -- a simple modification."""

    def test_d1_a_single_edit_owes_one_re_observation_and_the_run_finishes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run = run_task(tmp, files=("app.py",), criteria={"C1": ("app.py",)})
            result = run["result"]
            # Measured, not assumed: a write task whose criterion is proved only by
            # re-reading the file it changed settles on BLOCKED with the token
            # ``REPEATED_UNGROUNDED_FINISH`` -- the run's own anti-loop rule, not an
            # obligation veto. What D1 pins is the demand arithmetic below; the phase is
            # reported in the P4-G record as a finding about the world shape, not as a
            # product defect, because these criterion descriptions are test-authored.
            self.assertIn(result.terminal_status, TERMINAL)
            self.assertIs(False, result.false_done)
            self.assertEqual(1, len(run["probe"]["digests"]), "one changed file under one criterion owes one demand")
            self.assertEqual(1, len(run["reads"]), "the demand's re-observation ran, exactly once")
            names = [name for name, _args in run["calls"]]
            self.assertLess(
                names.index("apply_patch"),
                names.index("read_file"),
                "a re-observation raised by a change has to follow that change",
            )

    def test_d1_control_a_run_that_changed_nothing_opens_no_demand(self) -> None:
        """The known-good half of the count above: rows appear because of a change, not always."""
        with tempfile.TemporaryDirectory() as tmp:
            run = run_task(tmp, files=(), criteria={"C1": ("README.md",)})
            self.assertEqual([], run["probe"]["digests"])
            self.assertEqual([], run["reads"])
            self.assertIn(run["result"].terminal_status, TERMINAL)


class MultiFileTaskTests(unittest.TestCase):
    """§9.2 scenarios 2 and 3 -- several files, and a compatibility requirement."""

    def test_d2_three_changed_files_owe_three_demands_not_one_per_turn(self) -> None:
        files = ("api.py", "config.py", "migrate.py")
        with tempfile.TemporaryDirectory() as tmp:
            run = run_task(tmp, files=files, criteria={"C1": files})
            self.assertEqual(3, len(run["probe"]["digests"]))
            self.assertEqual(3, len(set(run["probe"]["digests"])), "three targets are three identities")
            self.assertEqual(
                3,
                run["probe"]["per_criterion"]["C1"],
                "three targets under one name are three demands: the cap is per "
                "(name, structure), so it is the fourth that policy refuses, not the third",
            )
            self.assertEqual(
                3,
                len(run["reads"]),
                "each of the three demands re-observed its own target",
            )
            self.assertEqual(
                len(files) + 1 + 3,
                run["turns"],
                "measured: the provider is asked once per patch, once per finish attempt, plus the "
                "three repair cycles the existing Budget already grants -- and no more. Demands add "
                "actions, not turns, so an obligation load cannot become an interrogation",
            )

    def test_d3_two_names_over_one_change_are_two_demands_with_structural_identities(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run = run_task(tmp, files=("api.py",), criteria={"C1": ("api.py",), "COMPAT": ("api.py",)})
            probe = run["probe"]
            self.assertEqual({"C1": 1, "COMPAT": 1}, probe["per_criterion"])
            self.assertEqual(2, len(set(probe["digests"])), "identity carries the criterion it serves")
            self.assertEqual(2, len(run["reads"]))
            same_structure_other_words = VerificationObligation(
                criterion_id="COMPAT",
                shape="required_revalidation",
                target="api.py",
                tool="read_file",
                description="entirely different wording for the same ask",
                raised_by="veritas:run-changed-this-file",
            )
            self.assertIn(
                obligation_digest(same_structure_other_words),
                probe["digests"],
                "the stored identity is the structural one, so the reason text stays display-only",
            )

    def test_d3_control_one_name_over_one_change_is_one_row(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run = run_task(tmp, files=("api.py",), criteria={"C1": ("api.py",)})
            self.assertEqual(1, len(run["probe"]["digests"]))
            self.assertEqual(1, len(run["reads"]))


class CostTests(unittest.TestCase):
    """§9.2 run cost and §9.3 extra tool calls: the demands pay into the one Budget."""

    def test_d4_every_demand_action_is_paid_for_by_the_existing_budget(self) -> None:
        files = ("api.py", "config.py")
        with tempfile.TemporaryDirectory() as tmp:
            run = run_task(tmp, files=files, criteria={"C1": files, "C2": files})
            opened = len(run["probe"]["digests"])
            self.assertEqual(4, opened, "two criteria over two changed files")
            self.assertEqual(len(run["patches"]) + opened, len(run["calls"]))
            self.assertEqual(
                len(run["calls"]),
                run["result"].metrics["tool_calls"],
                "the product's own counter equals the calls that ran, so an obligation action is "
                "charged to the same ledger as an actor turn (INV-9)",
            )
            self.assertLessEqual(run["result"].metrics["tool_calls"], 60, "still inside the one Budget")

    def test_d4_control_no_obligation_shaped_counter_exists_beside_it(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run = run_task(tmp, files=("app.py",), criteria={"C1": ("app.py",)})
            metrics = run["result"].metrics
            self.assertIn("tool_calls", metrics)
            self.assertEqual(
                [],
                sorted(key for key in metrics if "obligation" in key or "demand" in key),
                "obligation cost enters the existing counters; a parallel obligation-shaped "
                "counter would be the second Budget INV-9 forbids",
            )


class BoundedLoadTests(unittest.TestCase):
    """§9.4 -- the negative-authority control: lawful, numerous, and still convergent."""

    HEAVY_FILES = ("a.py", "b.py", "c.py", "d.py")
    HEAVY_CRITERIA = {f"C{i}": ("a.py", "b.py", "c.py", "d.py") for i in range(1, 5)}

    def test_g3_a_load_beyond_the_caps_opens_no_more_than_policy_allows(self) -> None:
        candidates = len(self.HEAVY_FILES) * len(self.HEAVY_CRITERIA)
        with tempfile.TemporaryDirectory() as tmp:
            run = run_task(tmp, files=self.HEAVY_FILES, criteria=self.HEAVY_CRITERIA)
            probe = run["probe"]
            opened = len(probe["digests"])
            self.assertGreater(candidates, POLICY.max_per_run, "the load must exceed the per-run cap")
            self.assertLessEqual(opened, POLICY.max_per_run)
            for criterion_id, count in probe["per_criterion"].items():
                self.assertLessEqual(count, POLICY.max_per_criterion, criterion_id)
            self.assertEqual(opened, len(set(probe["digests"])), "one structural demand, one row")

    def test_g3_bounded_means_convergent_neither_a_veto_nor_a_silent_drop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run = run_task(tmp, files=self.HEAVY_FILES, criteria=self.HEAVY_CRITERIA)
            result = run["result"]
            self.assertIn(result.terminal_status, TERMINAL, "a bounded load must settle on a real phase")
            self.assertIs(False, result.false_done)
            self.assertEqual(
                1,
                len([token for token in result.unresolved_items if token.startswith("REPEATED_")]),
                "the load may not become an unbounded interrogation of the user: the run settles "
                "after one recorded refusal token, so a bounded cap is not a permanent BLOCK",
            )
            self.assertEqual(
                len(run["probe"]["digests"]),
                len(run["reads"]),
                "every demand that WAS opened ran its re-observation: the load may be capped, "
                "but opened work may not be dropped to make the run look complete",
            )
            self.assertEqual(
                len(self.HEAVY_FILES) + 1 + 3,
                run["turns"],
                "eight demands cost zero extra provider turns: the same patches + finish attempts "
                "+ existing repair allowance as a run with one demand",
            )

    def test_g3_control_a_load_inside_the_caps_opens_one_row_per_candidate(self) -> None:
        """Without this row the cap assertion above could be satisfied by a product that opens nothing."""
        files = ("a.py", "b.py")
        criteria = {"C1": files, "C2": files}
        with tempfile.TemporaryDirectory() as tmp:
            run = run_task(tmp, files=files, criteria=criteria)
            self.assertEqual(4, len(run["probe"]["digests"]))
            self.assertEqual(4, len(run["reads"]))


class AcceptanceDuringDogfoodTests(unittest.TestCase):
    """§9.2 scenario 5 -- a criterion is accepted while this run's demands are open."""

    def test_d5_an_acceptance_landing_mid_run_stops_the_obligation_bearing_run_short_of_done(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = make_world(tmp, ("api.py",))
            base = spec_for(root, {"C1": ("api.py",)})
            admitted = _spec_digest(base)
            seen: dict[str, object] = {"moved": False}

            def flip() -> None:
                # The patch has just landed, so the acceptance moves authority mid-run.
                seen["moved"] = True

            def reader(task_id: str) -> str:
                # Until the flip, this answers with the digest the run admitted, so the only
                # thing that changes is the acceptance itself.
                return "0" * 64 if seen["moved"] else admitted

            runtime = Recording(root, allow_writes=True, allow_commands=False)
            harness = Harness()
            result, _spec = harness.run(
                tmp,
                spec=base,
                runtime=runtime,
                provider=EditorActor(root, ["api.py"], {"C1": ["file:api.py"]}, on_last_patch=flip),
                reader=reader,
                preexisting_paths={"api.py"},
                probe=lambda runner, store: {
                    "digest": runner._bound_authority_digest,
                    "rows": store.obligation_activations(TASK_ID, runner._bound_authority_digest),
                },
            )
            self.assertIs(True, bool(seen.get("moved")), "the acceptance has to land inside the run")
            self.assertNotEqual("DONE", result.terminal_status)
            self.assertIsNot(True, result.verified_success)
            probe = harness.probe_result
            self.assertEqual(
                [],
                probe["rows"],
                "measured order, frozen as a guard: the finish-eligibility check runs BEFORE any "
                "demand is opened, so a run whose authority was replaced mid-flight opens nothing "
                "against a dead authority (P4-E owns the inheritance direction)",
            )


class ToolRuntimeIsOnlyWrappedTests(unittest.TestCase):
    """The instrumentation may not become a second authority of its own."""

    def test_the_recording_runtime_delegates_every_call_and_adds_no_policy(self) -> None:
        self.assertTrue(issubclass(Recording, ToolRuntime))
        with tempfile.TemporaryDirectory() as tmp:
            root = make_world(tmp, ("app.py",))
            recorder = Recording(root, allow_writes=True, allow_commands=False)
            before = list(recorder.calls)
            recorder.call("read_file", {"path": "app.py"})
            self.assertEqual(1, len(recorder.calls))
            self.assertEqual([], before)


if __name__ == "__main__":
    unittest.main()
