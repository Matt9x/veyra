import unittest

from tests.test_context_engine import tiny_budget_with_headroom

from veritas.context import ContextBuilder
from veritas.contracts import ActorDecision, Criterion, Observation, ObservationStatus, TaskSpec
from veritas.provider import ProviderError, ScriptedProvider
from veritas.state import RunState


class ProviderContextTests(unittest.TestCase):
    def test_scripted_provider_returns_decisions_in_order(self):
        provider = ScriptedProvider(
            [
                ActorDecision(kind="request_input", question="Which file?")
            ]
        )
        decision = provider.decide({"task": "find"})
        self.assertEqual(decision.kind, "request_input")
        with self.assertRaises(ProviderError):
            provider.decide({"task": "find"})

    def test_context_keeps_task_constraints_when_observations_are_truncated(self):
        spec = TaskSpec(
            task_id="task-1",
            repo_root=".",
            request="read the file",
            allowed_paths=["src"],
            must_not_modify=["tests"],
            success_conditions=[Criterion(criterion_id="C1", description="file read", evidence_method="read_file")],
        )
        state = RunState(run_id="run-1", task_id="task-1", current_goal="locate file")
        # Budget DERIVED from the real floor rather than hardcoded: the floor is a
        # function of the Z0 prefix, which grows with the tool surface (ADR-0048
        # through ADR-0051 each moved it). A hardcoded number silently rots at each
        # addition -- see `test_context_engine.tiny_budget_with_headroom`.
        budget = tiny_budget_with_headroom(spec, state, ["x" * 400])
        context = ContextBuilder(max_chars=budget).build(spec, state, ["x" * 400])
        self.assertLessEqual(len(context), budget)
        self.assertIn("read the file", context)
        self.assertIn("must_not_modify", context)
        self.assertIn("truncated", context)

    def test_context_exposes_observation_evidence_references(self):
        spec = TaskSpec(
            task_id="task-2",
            repo_root=".",
            request="read the file",
            success_conditions=[Criterion(criterion_id="C1", description="file read", evidence_method="read_file")],
        )
        state = RunState(run_id="run-2", task_id="task-2", current_goal="read")
        observation = Observation(
            invocation_id="inv-2",
            tool="read_file",
            status=ObservationStatus.SUCCEEDED,
            evidence_refs=["file:README.md#hash:1-2"],
        )
        context = ContextBuilder().build(spec, state, [observation])
        self.assertIn("file:README.md#hash:1-2", context)


if __name__ == "__main__":
    unittest.main()
