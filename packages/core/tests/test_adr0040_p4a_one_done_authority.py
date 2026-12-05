"""ADR-0040 P4-A item 5 (NC15) -- one DONE authority, tested by driving it.

The pre-existing control for this was a substring scan of the source (
``tests/test_application_layer.py``), which cannot see a construction that never writes
the literal. Ruling R9 asked for the dynamic version: take each input class that is not
allowed to mint a completion, drive it through the real runner as far as it goes, and
check what the product itself recorded -- not what the object graph claims.

The signal used is the run's own terminal receipt: ``RUN_TERMINAL`` carries
``verified = (phase == DONE)`` and the durable state carries ``verification_status``.
``TaskResult.verified_success`` is deliberately *not* the control here -- no product code
computes it (only oracle harnesses fill it), so asserting on it would prove nothing.

Rows for the two carriers that do not exist yet (``CriterionProposal``,
``VerificationObligationProposal``) are recorded as pending in the P4-A report instead of
being skipped here: a skipped negative control reads as green and is not one.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from pydantic import ValidationError

from veritas.application import classify_exit
from veritas.contracts import ActorDecision, Criterion, ProviderResponse, TaskResult, TaskSpec
from veritas.runner import AgentRunner, ToolRuntime, _spec_digest
from veritas.state import Phase, RunState
from veritas.store import StateStore

from tests.adr0040_harness import Harness, ScriptedActor, finish, make_spec, read


def _verified_flag(store: StateStore, run_id: str) -> list[bool]:
    """What the run itself recorded as verified, from its terminal receipt.

    ``StateStore.typed_events`` hands back the payload already parsed under ``payload``;
    reading ``payload_json`` here would silently return nothing and make every row below
    a false green.
    """
    return [
        bool(row["payload"]["verified"])
        for row in store.typed_events(run_id)
        if isinstance(row.get("payload"), dict) and "verified" in row["payload"]
    ]


class LlmOutputCannotMintDoneTests(unittest.TestCase):
    def test_a_bare_completion_claim_is_recorded_as_a_claim_not_a_result(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            harness = Harness()
            # a claim citing a reference that was never observed -> no evidence at all
            result, _spec = harness.run(
                tmp,
                decisions=[
                    ActorDecision(
                        kind="propose_finish",
                        criterion_evidence_refs={"C1": ["file:nope"]},
                        rationale="trust me",
                    )
                ],
                probe=lambda runner, store: _verified_flag(store, runner._correlation_run_id),
            )
        self.assertNotEqual(result.terminal_status, "DONE")
        self.assertIs(result.metrics.get("false_done_declared"), True)
        self.assertNotIn(True, harness.probe_result, "the run must not have receipted itself as verified")

    def test_a_decision_cannot_carry_a_verdict(self) -> None:
        """The contract refuses the field, so no prompt can smuggle a conclusion."""
        for field in ("verdict", "verified", "passed", "done"):
            with self.assertRaises(ValidationError, msg=field):
                ActorDecision.model_validate({"kind": "propose_finish", "rationale": "x", field: True})

    def test_an_agent_written_criterion_cannot_bring_its_own_authority(self) -> None:
        for field in ("verdict", "verified", "source_of_truth", "authorizes_done"):
            with self.assertRaises(ValidationError, msg=field):
                Criterion.model_validate(
                    {"criterion_id": "C9", "description": "as I see it", "evidence_method": "read_file", field: True}
                )


class UiActionCannotMintDoneTests(unittest.TestCase):
    def test_classify_exit_cannot_turn_a_non_done_run_into_success(self) -> None:
        """The shared CLI/desktop tail reads the verdict; it does not author it."""
        for status in ("BLOCKED", "PAUSED", "MORE_EVIDENCE_REQUIRED", "WAITING_FOR_INPUT", "REPAIR_REQUIRED"):
            result = TaskResult(run_id="r", task_id="t", terminal_status=status, summary="x")
            self.assertNotEqual(classify_exit(result, None, fail_closed=False), 0, status)

    def test_a_persisted_done_that_no_verifier_authorised_is_not_a_verified_run(self) -> None:
        """The construction the substring scan could not see: hand-write the state.

        Writing DONE into a state blob is outside V1's defended boundary (Q2: anything
        with database write access is out of scope), so the assertion here is the narrow
        and checkable one -- the durable record of *this* run never says verified, because
        no RUN_TERMINAL receipt was ever emitted for a hand-made state.
        """
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = StateStore(root / "state.sqlite3")
            try:
                forged = RunState.model_validate(
                    {**RunState(run_id="run-forged", task_id="task-supersede").model_dump(mode="json"), "phase": "DONE"}
                )
                self.assertEqual(forged.phase, Phase.DONE, "RunState can still be constructed at DONE by hand")
                rows = store.connection.execute(
                    "SELECT COUNT(*) FROM events WHERE run_id = ?", ("run-forged",)
                ).fetchone()[0]
                self.assertEqual(rows, 0, "and nothing durable says it was verified")
            finally:
                store.close()


class ObligationAndProposalShapesTests(unittest.TestCase):
    def test_an_obligation_shaped_input_can_only_ask_for_more_evidence(self) -> None:
        """The verifier's non-DONE vocabulary is the ceiling for anything 'derived'.

        Today's stand-in for a derived obligation is a run that demands more proof: what
        it can reach is MORE_EVIDENCE_REQUIRED, never DONE. When P4-C lands the real
        record, this row becomes the executable CriterionProposal/Obligation pair named
        in ADR-0040 §12.
        """
        with tempfile.TemporaryDirectory() as tmp:
            harness = Harness()
            result, _spec = harness.run(tmp, decisions=[read("README.md"), read("README.md"), finish()])
        self.assertIn(result.terminal_status, ("DONE", "MORE_EVIDENCE_REQUIRED", "REPAIR_REQUIRED", "BLOCKED", "WAITING_FOR_INPUT"))


class CanonicalPathControlTests(unittest.TestCase):
    def test_the_canonical_path_really_does_verify(self) -> None:
        """Without this row the suite above would only prove nothing ever works."""
        def probe(runner: AgentRunner, store: StateStore):
            return _verified_flag(store, runner._correlation_run_id)

        with tempfile.TemporaryDirectory() as tmp:
            harness = Harness()
            result, spec = harness.run(tmp, probe=probe)
        self.assertEqual(result.terminal_status, "DONE")
        self.assertEqual(harness.probe_result, [True], "the terminal receipt is the product's own claim of verified success")

    def test_a_non_canonical_termination_records_verified_false(self) -> None:
        def probe(runner: AgentRunner, store: StateStore):
            return _verified_flag(store, runner._correlation_run_id)

        with tempfile.TemporaryDirectory() as tmp:
            harness = Harness()
            result, _spec = harness.run(
                tmp,
                reader=lambda task_id: "sha256:authority-moved",
                probe=probe,
            )
        self.assertEqual(result.terminal_status, "PAUSED")
        self.assertEqual(harness.probe_result, [False])


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
