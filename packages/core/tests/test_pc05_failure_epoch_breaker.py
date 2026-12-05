"""PC-05 regression locks: same failure without new evidence is counted.

Evidence base: DF-01_ATTEMPT_2E ended BLOCKED with "budget exhausted" at tool
budget 60/60 after 15 identical ``apply_patch`` failures and 15 identical test
failures, separated by 29 zero-information dedup read receipts, with the
repeated-failure breaker NEVER firing. Root cause was a single accounting
defect with two jointly necessary halves:

- **M1** the breaker's evidence watermark was ``count(SUCCEEDED) +
  len(files_touched)``, which counts an unchanged/dedup read receipt as new
  evidence, while the finish path's own watermark (``_evidence_events``)
  explicitly excludes it -- so every dedup re-read reset the counter;
- **M2** recurrence was compared against the immediately previous failure
  signature only, so an interleaved failure of a different kind reset it too.

Both halves are required: repairing either alone still exhausted the budget.

These locks pin the operator's frozen semantics --

    ZERO_INFORMATION_DEDUP_READ              = NOT_NEW_EVIDENCE
    FAILURE_ACCOUNTING                       = PER_SIGNATURE_PER_EVIDENCE_EPOCH
    FAILURE_RECURRENCE_REQUIRES_ADJACENCY    = NO
    HETEROGENEOUS_FAILURES_AGGREGATE         = NO
    MEANINGFUL_NEW_EVIDENCE                  = START_NEW_EPOCH

-- and nothing else. No new watchdog, no new threshold, no new budget, no
generic no-progress framework: the breaker reuses the product's existing
``_evidence_events`` predicate and its existing terminal semantics.

The historical before/after apparatus (the pre-repair arm and the semantics-only
oracle arm) lives OUTSIDE the canonical surface, in the ignored audit area of
this workspace. Like the PC-03 lock, this module depends on nothing but the
product itself -- not on a frozen commit remaining reachable.
"""

import hashlib
import json
import sys
import tempfile
import unittest

from pathlib import Path

import veritas.runner as runner_module

from veritas.contracts import (
    ActorDecision,
    Budget,
    Criterion,
    Observation,
    ObservationStatus,
    ProviderResponse,
    TaskSpec,
)
from veritas.owner_migration import DisposableFixtureScope
from veritas.runner import AgentRunner
from veritas.store import StateStore
from veritas.tools import ToolRuntime

BREAKER_SUMMARY = "repeated failure without new evidence"
BUDGET_SUMMARY = "budget exhausted"

# The three failure identities the fixture plays. Every one is produced by a
# fully SPECIFIED tool contract -- no guessing at an unstated vocabulary.
A_SIGNATURE = "apply_patch:PATCH_CONFLICT"   # A: create an existing path
B_SIGNATURE = "run_tests:TEST_FAILED"        # B: a command that exits non-zero
C_SIGNATURE = "read_file:NOT_FOUND"          # C: read a path that does not exist

README_TEXT = "pc05 fixture readme\nsecond physical line\n"
NOTES_TEXT = "pc05 fixture notes, previously unseen\n"

# An absolute interpreter, never a bare ``python``.
FAILING_TEST_ARGV = [sys.executable, "-c", "import sys; sys.exit(1)"]


def create_existing_path() -> ActorDecision:
    """`A` -- a deterministic PATCH_CONFLICT that cannot touch the disk.

    ``op="create"`` is the op a successful edit in this suite already uses; aimed
    at a path that exists it fails in the PRE-WRITE validation loop, so zero
    bytes can land and the fixture needs no rollback.
    """
    return ActorDecision(
        kind="tool_call",
        name="apply_patch",
        args={"changes": [{"op": "create", "path": "README.md", "content": "replaced\n"}]},
    )


def read_readme() -> ActorDecision:
    """`R` -- the FIRST one is real evidence; every later one is a
    zero-information unchanged/dedup receipt."""
    return ActorDecision(kind="tool_call", name="read_file", args={"path": "README.md"})


def read_notes() -> ActorDecision:
    """`RN` -- a previously unseen file: meaningful new evidence."""
    return ActorDecision(kind="tool_call", name="read_file", args={"path": "NOTES.md"})


def read_missing() -> ActorDecision:
    """`C` -- a third, distinct failure identity."""
    return ActorDecision(kind="tool_call", name="read_file", args={"path": "MISSING.md"})


def fail_tests() -> ActorDecision:
    """`B` -- a genuinely failing verification command."""
    return ActorDecision(kind="tool_call", name="run_tests", args={"commands": [FAILING_TEST_ARGV]})


def stop() -> ActorDecision:
    return ActorDecision(kind="request_input", question="fixture: stop here")


class ScriptedActor:
    """Plays a schedule, then keeps repeating its LAST entry forever.

    The model never decides to stop, so only the runner's own discipline can end
    the run -- which is exactly what makes the accounting observable.
    """

    provider_id = "fixture"
    model_id = "pc05-scripted"

    def __init__(self, decisions, tail=None):
        self.decisions = list(decisions)
        self.tail = tail if tail is not None else self.decisions[-1]
        self.calls = 0

    @property
    def manifest(self):
        return {"provider_id": self.provider_id, "model_id": self.model_id, "config_hash": "fixture"}

    def decide_response(self, context):
        decision = self.decisions[self.calls] if self.calls < len(self.decisions) else self.tail
        self.calls += 1
        return ProviderResponse(decision=decision)

    @property
    def decision_calls(self):
        return self.calls


def pc05_spec(root: str, *, max_same_failure: int | None = None) -> TaskSpec:
    """One criterion that only acting can satisfy, and a scripted actor that never
    proposes a finish: the terminal state is decided by the breaker, not the
    verifier."""
    budget = Budget() if max_same_failure is None else Budget(max_same_failure_without_new_evidence=max_same_failure)
    return TaskSpec(
        task_id="pc05-failure-epoch",
        repo_root=root,
        request="stop repeating the same failure without producing new evidence",
        success_conditions=[Criterion(criterion_id="C1", description="acted", evidence_method="apply_patch")],
        budget=budget,
    )


def run_fixture(tmp, actor, *, max_same_failure: int | None = None):
    """Run the fixture against the CURRENT product and return everything a test
    needs: the result, the observations, and whether anything landed on disk."""
    with DisposableFixtureScope() as fixture_scope:
        root = fixture_scope.root
        (root / "README.md").write_text(README_TEXT, encoding="utf-8", newline="\n")
        (root / "NOTES.md").write_text(NOTES_TEXT, encoding="utf-8", newline="\n")
        readme_before = hashlib.sha256((root / "README.md").read_bytes()).hexdigest()
        notes_before = hashlib.sha256((root / "NOTES.md").read_bytes()).hexdigest()

        store = StateStore(root / "state.sqlite3")
        try:
            spec = pc05_spec(str(root), max_same_failure=max_same_failure)
            assert spec.budget.max_tool_calls == 60, spec.budget.max_tool_calls
            runner = AgentRunner(
                provider=fixture_scope.bind_provider(actor),
                runtime=ToolRuntime(root, allow_commands=True),
                store=store,
                fixture_scope=fixture_scope,
            )
            result = runner.run(spec)
            events = store.events(run_id=result.run_id)
        finally:
            store.close()

        observations = [event["payload"] for event in events if event["event_type"] == "OBSERVATION"]
        mutations_landed = (
            hashlib.sha256((root / "README.md").read_bytes()).hexdigest() != readme_before
            or hashlib.sha256((root / "NOTES.md").read_bytes()).hexdigest() != notes_before
        )
        return result, observations, mutations_landed


def signature_sequence(observations) -> list[str]:
    """The failure signatures the run actually produced, in order."""
    return [
        AgentRunner._failure_signature(Observation.model_validate(item))
        for item in observations
        if item.get("status") != "SUCCEEDED"
    ]


def dedup_receipts(observations) -> int:
    """Zero-information read receipts: SUCCEEDED reads carrying ``unchanged_since``."""
    return sum(
        1
        for item in observations
        if item.get("tool") == "read_file"
        and item.get("status") == "SUCCEEDED"
        and (item.get("data") or {}).get("unchanged_since")
    )


def successful(observations) -> int:
    return sum(1 for item in observations if item.get("status") == "SUCCEEDED")


class ContextCapturingActor(ScriptedActor):
    """Same scripted schedule, but every provider turn's compiled context is kept
    so the Z4 obligation ledger can be read back turn by turn."""

    model_id = "pc05-capturing"

    def __init__(self, decisions, tail=None):
        super().__init__(decisions, tail=tail)
        self.contexts: list[str] = []

    def decide_response(self, context):
        self.contexts.append(context)
        return super().decide_response(context)


def zone(context: str, name: str) -> dict:
    for line in context.splitlines():
        if line.startswith(f"⟦{name}:"):
            return json.loads(line.split(" ", 1)[1])
    raise AssertionError(f"zone {name} missing in context")


def repeated_failure_obligations(context: str) -> list[str]:
    """The Z4 lines `_unresolved_obligations` derives from the breaker locals."""
    return [
        item
        for item in zone(context, "Z4").get("unresolved_obligations", [])
        if item.startswith("repeated failure")
    ]


def run_capturing_fixture(tmp, actor, *, max_same_failure: int | None = None):
    with DisposableFixtureScope() as fixture_scope:
        root = fixture_scope.root
        (root / "README.md").write_text(README_TEXT, encoding="utf-8", newline="\n")
        (root / "NOTES.md").write_text(NOTES_TEXT, encoding="utf-8", newline="\n")
        store = StateStore(root / "state.sqlite3")
        try:
            spec = pc05_spec(str(root), max_same_failure=max_same_failure)
            runner = AgentRunner(
                provider=fixture_scope.bind_provider(actor),
                runtime=ToolRuntime(root, allow_commands=True),
                store=store,
                fixture_scope=fixture_scope,
            )
            result = runner.run(spec)
        finally:
            store.close()
        return result, actor.contexts


def main_fixture_schedule() -> list[ActorDecision]:
    """The DF-01_ATTEMPT_2E shape, in miniature: `R (A R B R) x 20`.

    Two failure signatures, interleaved with zero-information re-reads. It is
    longer than the tool budget on purpose -- a run that survives it did not run
    out of schedule.
    """
    schedule = [read_readme()]
    for _ in range(20):
        schedule.extend([create_existing_path(), read_readme(), fail_tests(), read_readme()])
    return schedule


class MainFixtureTests(unittest.TestCase):
    """The load-bearing positive control: the heterogeneous no-progress loop that
    exhausted the tool budget before the repair must now be cut short by the
    EXISTING breaker, with the EXISTING terminal semantics."""

    def test_two_signatures_interleaved_with_dedup_reads_now_trip_the_breaker(self):
        schedule = main_fixture_schedule()
        self.assertGreater(len(schedule), 60)  # longer than the budget on purpose
        with tempfile.TemporaryDirectory() as tmp:
            result, observations, landed = run_fixture(tmp, ScriptedActor(schedule, tail=read_readme()))

        self.assertEqual(result.terminal_status, "BLOCKED")
        self.assertEqual(result.summary, BREAKER_SUMMARY)
        self.assertEqual(result.unresolved_items, [A_SIGNATURE])
        # nowhere near the 60-call budget DF-01_ATTEMPT_2E burned
        self.assertLess(result.metrics["tool_calls"], 20)
        self.assertEqual(result.metrics["tool_calls"], len(observations))

    def test_budget_exhaustion_is_no_longer_the_terminal_reason(self):
        with tempfile.TemporaryDirectory() as tmp:
            result, observations, _ = run_fixture(tmp, ScriptedActor(main_fixture_schedule(), tail=read_readme()))
        self.assertNotEqual(result.summary, BUDGET_SUMMARY)
        self.assertLess(result.metrics["tool_calls"], 60)
        # both failure identities really were played, so this is not a fixture
        # that simply never failed
        self.assertIn(A_SIGNATURE, signature_sequence(observations))
        self.assertIn(B_SIGNATURE, signature_sequence(observations))

    def test_the_load_bearing_premise_really_held(self):
        """A zero-information dedup receipt must actually have occurred BEFORE
        the breaker fired -- otherwise this fixture would prove nothing about M1."""
        with tempfile.TemporaryDirectory() as tmp:
            result, observations, _ = run_fixture(tmp, ScriptedActor(main_fixture_schedule(), tail=read_readme()))
        self.assertGreaterEqual(dedup_receipts(observations), 1)
        # ... and the OLD watermark would have moved on every one of them: the
        # run's raw SUCCEEDED count is strictly larger than its epoch value.
        self.assertGreater(successful(observations), 1)
        self.assertEqual(result.summary, BREAKER_SUMMARY)

    def test_the_fixture_cannot_mutate_the_repo(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, _, landed = run_fixture(tmp, ScriptedActor(main_fixture_schedule(), tail=read_readme()))
        self.assertFalse(landed)


class HeterogeneousFailuresDoNotAggregateTests(unittest.TestCase):
    """§6 load-bearing negative control: three DIFFERENT failures are three
    different identities. There is no generic "three failures = block"."""

    def test_three_distinct_failures_do_not_trip_the_breaker(self):
        with tempfile.TemporaryDirectory() as tmp:
            result, observations, _ = run_fixture(
                tmp,
                ScriptedActor([create_existing_path(), fail_tests(), read_missing()], tail=stop()),
            )
        self.assertEqual(result.terminal_status, "WAITING_FOR_INPUT")
        self.assertNotEqual(result.summary, BREAKER_SUMMARY)
        self.assertEqual(result.metrics["tool_calls"], 3)
        self.assertEqual(signature_sequence(observations), [A_SIGNATURE, B_SIGNATURE, C_SIGNATURE])


class NonAdjacentRepeatTests(unittest.TestCase):
    """§7 load-bearing control: recurrence is NOT adjacency-only.

    `A B A` with no new evidence at all -- not even one successful observation --
    must reach the existing threshold. This isolates M2 from M1 completely.
    """

    def test_repeat_separated_by_a_different_failure_still_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            result, observations, _ = run_fixture(
                tmp,
                ScriptedActor([create_existing_path(), fail_tests(), create_existing_path()], tail=stop()),
            )
        self.assertEqual(result.terminal_status, "BLOCKED")
        self.assertEqual(result.summary, BREAKER_SUMMARY)
        self.assertEqual(result.unresolved_items, [A_SIGNATURE])
        self.assertEqual(result.metrics["tool_calls"], 3)
        # no successful observation exists in this arm, so the epoch could not
        # have been reset by evidence: the second `A` is the second occurrence
        # of its own signature, one different failure later
        self.assertEqual(successful(observations), 0)
        self.assertEqual(signature_sequence(observations), [A_SIGNATURE, B_SIGNATURE, A_SIGNATURE])

    def test_the_run_is_not_ended_by_the_distinct_failures_alone(self):
        """The other half: `A B` without a recurrence is tolerated."""
        with tempfile.TemporaryDirectory() as tmp:
            result, observations, _ = run_fixture(
                tmp,
                ScriptedActor([create_existing_path(), fail_tests()], tail=stop()),
            )
        self.assertEqual(result.terminal_status, "WAITING_FOR_INPUT")
        self.assertEqual(result.metrics["tool_calls"], 2)
        self.assertEqual(signature_sequence(observations), [A_SIGNATURE, B_SIGNATURE])


class DedupReceiptDoesNotOpenANewEpochTests(unittest.TestCase):
    """§8 load-bearing control: M1 isolation.

    `R A R(dedup) A` -- the middle read is a zero-information receipt, so it must
    NOT advance the evidence epoch and the second `A` must reach the threshold.
    """

    def test_dedup_receipt_does_not_reset_the_failure_count(self):
        with tempfile.TemporaryDirectory() as tmp:
            result, observations, _ = run_fixture(
                tmp,
                ScriptedActor([read_readme(), create_existing_path(), read_readme(), create_existing_path()], tail=stop()),
            )
        # the premise: the third observation really is a dedup receipt, and it is
        # still a SUCCEEDED observation (which is why the old watermark moved)
        self.assertEqual(observations[2]["tool"], "read_file")
        self.assertEqual(observations[2]["status"], "SUCCEEDED")
        self.assertTrue((observations[2]["data"] or {}).get("unchanged_since"))
        self.assertEqual(dedup_receipts(observations), 1)
        self.assertEqual(successful(observations), 2)

        self.assertEqual(result.terminal_status, "BLOCKED")
        self.assertEqual(result.summary, BREAKER_SUMMARY)
        self.assertEqual(result.unresolved_items, [A_SIGNATURE])
        self.assertEqual(result.metrics["tool_calls"], 4)


class MeaningfulNewEvidenceOpensANewEpochTests(unittest.TestCase):
    """§9 load-bearing control: a meaningful evidence event DOES start a new
    epoch, so the repair cannot degenerate into "any second failure blocks"."""

    def test_previously_unseen_read_restarts_the_count(self):
        with tempfile.TemporaryDirectory() as tmp:
            result, observations, _ = run_fixture(
                tmp,
                ScriptedActor([create_existing_path(), read_notes(), create_existing_path()], tail=stop()),
            )
        # the second `A` belongs to a NEW epoch: count 1, so no premature block
        self.assertEqual(result.terminal_status, "WAITING_FOR_INPUT")
        self.assertNotEqual(result.summary, BREAKER_SUMMARY)
        self.assertEqual(result.metrics["tool_calls"], 3)
        self.assertEqual(successful(observations), 1)

    def test_the_next_repeat_after_the_new_evidence_fires(self):
        """Same arm, but the schedule continues with another `A`: the count is 1
        at tool 3, so the breaker fires at tool 4 -- not at tool 3."""
        with tempfile.TemporaryDirectory() as tmp:
            result, _, _ = run_fixture(
                tmp,
                ScriptedActor(
                    [create_existing_path(), read_notes(), create_existing_path(), create_existing_path()],
                    tail=stop(),
                ),
            )
        self.assertEqual(result.summary, BREAKER_SUMMARY)
        self.assertEqual(result.metrics["tool_calls"], 4)
        self.assertEqual(result.unresolved_items, [A_SIGNATURE])


class ThresholdIsUnchangedTests(unittest.TestCase):
    """§14: no new threshold was invented. The existing
    ``budget.max_same_failure_without_new_evidence`` is still the only bound."""

    def test_a_higher_configured_threshold_is_honoured(self):
        with tempfile.TemporaryDirectory() as tmp:
            result, observations, _ = run_fixture(
                tmp,
                ScriptedActor(
                    [
                        read_readme(),
                        create_existing_path(),
                        read_readme(),
                        create_existing_path(),
                        read_readme(),
                        create_existing_path(),
                    ],
                    tail=stop(),
                ),
                max_same_failure=3,
            )
        # three occurrences of one signature, each separated by a dedup receipt
        self.assertEqual(signature_sequence(observations), [A_SIGNATURE, A_SIGNATURE, A_SIGNATURE])
        self.assertEqual(dedup_receipts(observations), 2)
        self.assertEqual(result.summary, BREAKER_SUMMARY)
        self.assertEqual(result.metrics["tool_calls"], 6)

    def test_a_single_failure_does_not_block(self):
        with tempfile.TemporaryDirectory() as tmp:
            result, _, _ = run_fixture(tmp, ScriptedActor([create_existing_path()], tail=stop()))
        self.assertEqual(result.terminal_status, "WAITING_FOR_INPUT")
        self.assertEqual(result.metrics["tool_calls"], 1)

    def test_two_distinct_failures_do_not_block(self):
        with tempfile.TemporaryDirectory() as tmp:
            result, _, _ = run_fixture(tmp, ScriptedActor([create_existing_path(), fail_tests()], tail=stop()))
        self.assertEqual(result.terminal_status, "WAITING_FOR_INPUT")
        self.assertNotEqual(result.summary, BREAKER_SUMMARY)


class EvidenceWatermarkIsTheExistingPredicateTests(unittest.TestCase):
    """§0/§5: the breaker reuses the product's ONE evidence predicate. A second,
    competing definition of "new evidence" is what caused PC-05."""

    def test_evidence_events_excludes_a_zero_information_read_receipt(self):
        def observation(tool, status, data=None, error_class=None):
            return Observation(
                invocation_id="inv-fixture",
                tool=tool,
                status=status,
                error_class=error_class,
                data=data,
            )

        cases = [
            # counted: a real read and a landed mutation are verifier-relevant
            (observation("read_file", ObservationStatus.SUCCEEDED, {"path": "a.py", "text": "1: x"}), 1),
            (observation("apply_patch", ObservationStatus.SUCCEEDED, {"changes": [{"path": "a.py"}]}), 1),
            (observation("run_tests", ObservationStatus.SUCCEEDED, {"results": []}), 1),
            # NOT counted: the same range, unchanged -> the evidence ref set is
            # literally identical
            (observation("read_file", ObservationStatus.SUCCEEDED, {"path": "a.py", "unchanged_since": "inv-0"}), 0),
            # NOT counted: nothing verifier-relevant happened
            (observation("apply_patch", ObservationStatus.FAILED, {"message": "conflict"}, "PATCH_CONFLICT"), 0),
            (observation("read_file", ObservationStatus.DENIED, {"message": "gate"}, "ACTIONABILITY_GATE"), 0),
        ]
        for item, expected in cases:
            with self.subTest(tool=item.tool, status=item.status, expected=expected):
                self.assertEqual(AgentRunner._evidence_events([item]), expected)

        # negative control: the assertion above is not vacuous -- the counted and
        # uncounted shapes really do differ
        self.assertNotEqual(
            AgentRunner._evidence_events([cases[0][0]]),
            AgentRunner._evidence_events([cases[3][0]]),
        )

    def test_the_breaker_derives_its_epoch_from_that_predicate(self):
        """Source-level guard against M1 coming back: the removed watermark was
        an INDEPENDENT expression that counted dedup receipts."""
        source = Path(runner_module.__file__).read_text(encoding="utf-8")
        self.assertIn("evidence_epoch = self._evidence_events(observations)", source)
        self.assertNotIn("len(state.files_touched)", source)

    def test_failure_signature_identity_is_untouched(self):
        """PC-05 changes the accounting OVER signatures, never the identity."""
        from veritas.runner import ACTIONABILITY_GATE_CLASS

        cases = [
            (
                Observation(invocation_id="inv-1", tool="apply_patch", status=ObservationStatus.FAILED, error_class="PATCH_CONFLICT"),
                A_SIGNATURE,
            ),
            (
                Observation(invocation_id="inv-2", tool="run_tests", status=ObservationStatus.FAILED, error_class="TEST_FAILED"),
                B_SIGNATURE,
            ),
            (
                Observation(invocation_id="inv-3", tool="read_file", status=ObservationStatus.FAILED, error_class="NOT_FOUND"),
                C_SIGNATURE,
            ),
            # no error_class at all -> the status value is the discriminator
            (
                Observation(invocation_id="inv-4", tool="run_command", status=ObservationStatus.FAILED),
                "run_command:FAILED",
            ),
            # a ToolRuntime refusal that is not the actionability gate
            (
                Observation(invocation_id="inv-5", tool="run_command", status=ObservationStatus.DENIED, error_class="PERMISSION_DENIED"),
                "run_command:PERMISSION_DENIED",
            ),
        ]
        for item, expected in cases:
            with self.subTest(tool=item.tool, error_class=item.error_class):
                self.assertEqual(AgentRunner._failure_signature(item), expected)
                # the base signature is exactly two components joined by one colon
                self.assertEqual(AgentRunner._failure_signature(item).count(":"), 1)

        # the PC-03 G7 component still appends its fingerprint, and only then
        denial = Observation(
            invocation_id="inv-6",
            tool="read_file",
            status=ObservationStatus.DENIED,
            error_class=ACTIONABILITY_GATE_CLASS,
            data={"args_fingerprint": "a" * 64},
        )
        self.assertEqual(AgentRunner._failure_signature(denial), f"read_file:{ACTIONABILITY_GATE_CLASS}:{'a' * 64}")
        self.assertEqual(AgentRunner._failure_signature(denial).count(":"), 2)


class EpochIsSyncedBeforeTheContextIsBuiltTests(unittest.TestCase):
    """Load-bearing context control (§1/§2 of the precommit brief).

    The failure ledger is reconciled LAZILY -- only when the next non-success
    observation arrives -- but `_unresolved_obligations` renders it into Z4 at
    the start of EVERY provider turn. Without a sync at that point, a run that
    failed and then produced meaningful new evidence would still be handed the
    superseded failure on the following turn, contradicting
    `MEANINGFUL_NEW_EVIDENCE = START_NEW_EPOCH`.

    The two arms below are a matched pair and the negative control for each
    other: the ONLY difference between them is whether the observation between
    the failure and the next turn was meaningful evidence or a zero-information
    dedup receipt.
    """

    def test_meaningful_new_evidence_clears_the_stale_failure_obligation(self):
        actor = ContextCapturingActor(
            [create_existing_path(), read_notes(), stop()],
            tail=stop(),
        )
        with tempfile.TemporaryDirectory() as tmp:
            result, contexts = run_capturing_fixture(tmp, actor)

        self.assertEqual(result.terminal_status, "WAITING_FOR_INPUT")
        self.assertGreaterEqual(len(contexts), 3)
        # turn 1: nothing has failed yet
        self.assertEqual(repeated_failure_obligations(contexts[0]), [])
        # turn 2: the failure IS owed -- this is the line the next turn must drop
        turn_two = repeated_failure_obligations(contexts[1])
        self.assertEqual(len(turn_two), 1)
        self.assertIn(A_SIGNATURE, turn_two[0])
        # turn 3: a previously-unseen read opened a new epoch, so the superseded
        # failure must NOT still be rendered
        self.assertEqual(repeated_failure_obligations(contexts[2]), [])

    def test_dedup_read_preserves_the_failure_epoch_and_its_obligation(self):
        actor = ContextCapturingActor(
            [read_readme(), create_existing_path(), read_readme(), stop()],
            tail=stop(),
        )
        with tempfile.TemporaryDirectory() as tmp:
            result, contexts = run_capturing_fixture(tmp, actor)

        self.assertEqual(result.terminal_status, "WAITING_FOR_INPUT")
        self.assertGreaterEqual(len(contexts), 4)
        # turn 3 is the turn after the failure; turn 4 is the turn after the
        # zero-information dedup receipt, which must NOT start a new epoch
        self.assertEqual(len(repeated_failure_obligations(contexts[2])), 1)
        turn_four = repeated_failure_obligations(contexts[3])
        self.assertEqual(len(turn_four), 1)
        self.assertIn(A_SIGNATURE, turn_four[0])

    def test_the_sync_does_not_swallow_a_live_failure(self):
        """The other half of the negative control: with NO observation at all
        between the failure and the next turn, the obligation survives."""
        actor = ContextCapturingActor([create_existing_path(), stop()], tail=stop())
        with tempfile.TemporaryDirectory() as tmp:
            result, contexts = run_capturing_fixture(tmp, actor)

        self.assertEqual(result.terminal_status, "WAITING_FOR_INPUT")
        self.assertEqual(len(repeated_failure_obligations(contexts[0])), 0)
        self.assertEqual(len(repeated_failure_obligations(contexts[1])), 1)


if __name__ == "__main__":
    unittest.main()
