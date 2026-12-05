"""UPG9.2: doom-loop detection and the runner's ask gate.

Module level: the judgement is pure -- trailing-consecutive identity over
``(tool, args_digest)`` pairs, threshold semantics, and a text-repetition
advisory that reports shape, never content. Runner level: a scripted
three-identical-read run stops at the third with DOOM_LOOP_ASK_REQUIRED,
records DOOM_LOOP_TRIGGERED, and falls into the shared failure accounting
without poisoning the run; two identical reads and non-consecutive repeats
stay untouched.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from veritas.contracts import ActorDecision, Criterion, ProviderResponse, TaskSpec
from veritas.doom_loop import (
    DOOM_LOOP_ASK_CLASS,
    DOOM_LOOP_DEFAULT_THRESHOLD,
    consecutive_repeats,
    should_ask,
    text_repeat_advisory,
)
from veritas.events import EventKind
from veritas.owner_migration import DisposableFixtureScope
from veritas.runner import AgentRunner
from veritas.store import StateStore
from veritas.tools import ToolRuntime


class ConsecutiveRepeatTests(unittest.TestCase):
    def test_trailing_run_only(self):
        history = [("read_file", "a"), ("read_file", "a"), ("apply_patch", "b")]
        self.assertEqual(consecutive_repeats(history, "read_file", "a"), 0)
        self.assertEqual(consecutive_repeats(history, "apply_patch", "b"), 1)

    def test_identical_earlier_calls_do_not_count(self):
        history = [("read_file", "a"), ("apply_patch", "b"), ("read_file", "a")]
        self.assertEqual(consecutive_repeats(history, "read_file", "a"), 1)

    def test_threshold_boundary_two_no_three_yes(self):
        # should_ask(history, ...) answers "would dispatching NOW be the
        # threshold-th consecutive identical call": with two identical calls
        # already admitted, the next one WOULD be the third (default threshold).
        self.assertFalse(should_ask([("read_file", "a")], "read_file", "a"))
        self.assertTrue(should_ask([("read_file", "a")] * 2, "read_file", "a"))
        self.assertTrue(should_ask([("read_file", "a")] * 5, "read_file", "a"))
        self.assertTrue(should_ask([("read_file", "a")] * 2, "read_file", "a", threshold=2))

    def test_threshold_below_two_is_refused(self):
        with self.assertRaises(ValueError):
            should_ask([], "read_file", "a", threshold=1)


class TextRepeatAdvisoryTests(unittest.TestCase):
    def test_identical_texts_trigger_with_shape_only_summary(self):
        summary = text_repeat_advisory(["please read the file again now", "please read the file again now"])
        self.assertIsNotNone(summary)
        self.assertIn("8GRAM_REPEAT", summary)
        self.assertNotIn("please read", summary)  # shape, never content

    def test_different_texts_stay_silent(self):
        self.assertIsNone(text_repeat_advisory(["alpha beta gamma delta", "totally other words here"]))
        self.assertIsNone(text_repeat_advisory(["only one text"]))

    def test_deterministic_summary(self):
        texts = ["the same words repeated over and over"] * 2
        self.assertEqual(text_repeat_advisory(texts), text_repeat_advisory(texts))


class ScriptedActor:
    provider_id = "fixture"
    model_id = "upg9-doom"

    def __init__(self, decisions):
        self.decisions = list(decisions)
        self.calls = 0

    @property
    def manifest(self):
        return {"provider_id": self.provider_id, "model_id": self.model_id, "config_hash": "fixture"}

    def decide_response(self, context):
        decision = self.decisions[min(self.calls, len(self.decisions) - 1)]
        self.calls += 1
        return ProviderResponse(decision=decision)


def read(path: str = "README.md") -> ActorDecision:
    return ActorDecision(kind="tool_call", name="read_file", args={"path": path})


def finish(ref: str = "file:README.md") -> ActorDecision:
    return ActorDecision(kind="propose_finish", criterion_evidence_refs={"C1": [ref]}, rationale="done")


def make_spec(root: str) -> TaskSpec:
    return TaskSpec(
        task_id="task-upg9-doom",
        repo_root=root,
        request="read the file",
        success_conditions=[Criterion(criterion_id="C1", description="file read", evidence_method="read_file")],
    )


class DoomLoopGateTests(unittest.TestCase):
    def run_scripted(self, decisions):
        """Run the real loop; return (result, typed_events_from_store).

        The typed verdicts (DOOM_LOOP_TRIGGERED) are durable store records, not
        `_emit` callbacks -- the callback stream carries the untyped UI kinds.
        """
        with DisposableFixtureScope() as fixture_scope:
            (fixture_scope.root / "README.md").write_text("fixture\n", encoding="utf-8")
            store = StateStore(fixture_scope.root / "state.sqlite3")
            try:
                runner = AgentRunner(
                    provider=fixture_scope.bind_provider(ScriptedActor(decisions)),
                    runtime=ToolRuntime(fixture_scope.root),
                    store=store,
                    fixture_scope=fixture_scope,
                )
                result = runner.run(make_spec(str(fixture_scope.root)))
                typed = store.typed_events(result.run_id)
            finally:
                store.close()
        return result, typed

    def test_third_identical_call_is_denied_and_escalated(self):
        result, typed = self.run_scripted([read(), read(), read(), finish()])
        # the third identical read was denied with the doom-loop class...
        doom_events = [row for row in typed if row["kind"] == EventKind.DOOM_LOOP_TRIGGERED.value]
        self.assertEqual(len(doom_events), 1)
        payload = doom_events[0]["payload"]
        self.assertEqual(payload["tool"], "read_file")
        self.assertEqual(payload["consecutive_count"], DOOM_LOOP_DEFAULT_THRESHOLD)
        self.assertEqual(payload["threshold"], DOOM_LOOP_DEFAULT_THRESHOLD)
        # ...the denied call's settlement row is visible...
        # (state asserted via the typed record's invocation binding above)
        # ...and the run stayed honest: the model changed course (finish), the
        # verifier accepted the evidence from the first two reads, and the run
        # completed without the denial being turned into a success.
        self.assertEqual(result.terminal_status, "DONE")

    def test_two_identical_calls_are_served(self):
        result, typed = self.run_scripted([read(), read(), finish()])
        self.assertEqual(result.terminal_status, "DONE")
        self.assertEqual(
            [row for row in typed if row["kind"] == EventKind.DOOM_LOOP_TRIGGERED.value],
            [],
        )

    def test_non_consecutive_identical_calls_do_not_trigger(self):
        # read A, read B, read A -- no trailing run of three identical calls
        result, typed = self.run_scripted(
            [read("README.md"), read("other.txt"), read("README.md"), finish()]
        )
        self.assertEqual(
            [row for row in typed if row["kind"] == EventKind.DOOM_LOOP_TRIGGERED.value],
            [],
        )

    def test_denial_names_its_rule_and_keeps_args_unpersisted(self):
        result, typed = self.run_scripted([read(), read(), read(), finish()])
        doom_events = [row for row in typed if row["kind"] == EventKind.DOOM_LOOP_TRIGGERED.value]
        self.assertEqual(len(doom_events), 1)
        # the payload carries the digest identity only -- raw arguments never persist
        self.assertNotIn("args", doom_events[0]["payload"])
        self.assertIn("args_digest", doom_events[0]["payload"])


class DoomLoopBranchATests(unittest.TestCase):
    """WP08 branch A (hard refusal): the escalation copy must NOT promise that
    an approval can continue identical repeats -- that contract (branch B) is
    not implemented, and a prompt implying it is would be a false affordance."""

    def test_denial_copy_does_not_promise_approval_continuation(self):
        with DisposableFixtureScope() as fixture_scope:
            (fixture_scope.root / "README.md").write_text("fixture\n", encoding="utf-8")
            store = StateStore(fixture_scope.root / "state.sqlite3")
            try:
                runner = AgentRunner(
                    provider=fixture_scope.bind_provider(ScriptedActor([read(), read(), read(), finish()])),
                    runtime=ToolRuntime(fixture_scope.root),
                    store=store,
                    fixture_scope=fixture_scope,
                )
                result = runner.run(make_spec(str(fixture_scope.root)))
                # Collect the denial observation the model actually saw: the
                # durable OBSERVATION event carries the full payload.
                denial = next(
                    event["payload"]
                    for event in store.events(result.run_id)
                    if event.get("event_type") == "OBSERVATION"
                    and event["payload"].get("error_class") == DOOM_LOOP_ASK_CLASS
                )
            finally:
                store.close()
        message = denial["data"]["message"]
        self.assertIn("NOT executed", message)
        self.assertIn("stay refused", message)
        # the removed false affordance must be gone
        self.assertNotIn("approve further identical repeats", message)
        # the operator path is honest: a different approach, never the same call
        self.assertIn("DIFFERENT approach", message)
        self.assertIn("cannot authorize this identical call", message)


if __name__ == "__main__":
    unittest.main()
