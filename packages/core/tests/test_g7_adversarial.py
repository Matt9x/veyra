"""Deterministic multi-file adversarial scenario (overnight mandate section 26).

One scripted run walks the full failure-and-recovery arc that the real-model
beta exhibited, with zero model calls:

    long exploration (streak past the soft signal AND the hard gate)
    -> gate denies the undeclared read
    -> declared BLOCKING_UNKNOWN read is admitted
    -> first edit (progress resets the counters)
    -> failing test (failure enters the Z4 obligations)
    -> fixing edit -> passing test
    -> grounded finish -> verifier-approved DONE where Job Objects are supported
                       or safe refusal of the declared check elsewhere

Along the way it pins the context invariants that must hold in every turn:
task_intent always visible, the Z0/Z1 prefix byte-stable (cache epoch never
moves), and the Z4 actionability block present exactly while the streak says
the model is drifting.
"""

import hashlib
import json
import unittest
from pathlib import Path

from veritas.contracts import ActorDecision, Criterion, IntentAssertion, ProviderResponse, TaskSpec, VerificationCheck
from veritas.owner_migration import DisposableFixtureScope
from veritas.process_tree import ISOLATION_SUPPORTED
from veritas.runner import AgentRunner
from veritas.store import StateStore
from veritas.tools import ToolRuntime


class ContextCapturingActor:
    provider_id = "fixture"
    model_id = "g7-adversarial"

    def __init__(self, decisions):
        self.decisions = list(decisions)
        self.calls = 0
        self.contexts: list[str] = []

    @property
    def manifest(self):
        return {"provider_id": self.provider_id, "model_id": self.model_id, "config_hash": "fixture"}

    def decide_response(self, context):
        self.contexts.append(context)
        decision = self.decisions[min(self.calls, len(self.decisions) - 1)]
        self.calls += 1
        return ProviderResponse(decision=decision)


def zone(context: str, zone: str) -> dict:
    for line in context.splitlines():
        if line.startswith(f"⟦{zone}:"):
            return json.loads(line.split(" ", 1)[1])
    raise AssertionError(f"zone {zone} missing in context")


def wire_bytes(context: str, zone: str) -> str:
    for line in context.splitlines():
        if line.startswith(f"⟦{zone}:"):
            return line
    raise AssertionError(f"zone {zone} missing")


class MultiFileAdversarialFlow(unittest.TestCase):
    def test_exploration_gate_progress_obligation_repair_done(self):
        with DisposableFixtureScope() as fixture_scope:
            root = fixture_scope.root
            (root / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
            (root / "test_app.py").write_text(
                "import unittest\nimport app\n\nclass T(unittest.TestCase):\n"
                "    def test_value(self):\n        self.assertEqual(app.VALUE, 2)\n",
                encoding="utf-8",
            )
            # hash the bytes that are actually on disk: on Windows write_text
            # translates \n to \r\n, and the patch contract hashes raw bytes
            app_hash = hashlib.sha256((root / "app.py").read_bytes()).hexdigest()

            def read(path="app.py", rationale=None):
                args = {"path": path}
                return ActorDecision(kind="tool_call", name="read_file", args=args, rationale=rationale)

            spec = TaskSpec(
                task_id="adversarial",
                repo_root=str(root),
                request="raise app.VALUE to 2 and keep the unittest green",
                allowed_paths=["."],
                success_conditions=[Criterion(criterion_id="C1", description="value is 2", evidence_method="run_tests")],
                # The requested invariant stated as a content fact about the
                # artifact. Any mutating run needs a semantic anchor since the P0
                # generic false-done closure, and this one genuinely distinguishes
                # `VALUE = 2` from the pre-edit `VALUE = 1`.
                intent_assertions=[
                    IntentAssertion(
                        assertion_id="a-value-is-2",
                        criterion_ids=["C1"],
                        kind="required_module_constant",
                        params={"path": "app.py", "name": "VALUE", "value": 2},
                    )
                ],
                verification_plan=[
                    VerificationCheck(check_id="V1", criterion_ids=["C1"], argv=["python", "-m", "unittest", "-q", "test_app"], cwd=".", timeout_s=120)
                ],
            )
            decisions = [
                # 1-3: legitimate orientation; streak reaches 3
                read("app.py"), read("test_app.py"), read("app.py"),
                # 4-10: drift - seven more reads of the same file, no declared unknown
                *[read("test_app.py" if i % 2 == 0 else "app.py") for i in range(7)],
                # 11: undeclared read past the hard gate -> DENIED, not executed
                read(),
                # 12: declared unknown -> admitted
                read("test_app.py", rationale="BLOCKING_UNKNOWN: whether the test reads VALUE directly or through a getter"),
                # 13: first real progress: the smallest justified edit
                ActorDecision(kind="tool_call", name="apply_patch", args={"changes": [
                    {"op": "update", "path": "app.py", "old_lines": ["VALUE = 1"], "new_lines": ["VALUE = 2"], "expected_hash": app_hash},
                ]}),
                # 14: a verification run against a deliberately stale expectation
                # fails -> the failure must enter the obligations ledger
                ActorDecision(kind="tool_call", name="run_tests", args={"commands": [["python", "-c", "import app; assert app.VALUE == 3"]]}),
                # 15: the real verification command
                ActorDecision(kind="tool_call", name="run_tests", args={"commands": [["python", "-m", "unittest", "-q", "test_app"]]}),
                # 16: grounded finish
                ActorDecision(kind="tool_call", name="read_file", args={"path": "app.py"}),
                ActorDecision(kind="propose_finish", criterion_evidence_refs={"C1": ["file:app.py"]}, rationale="value raised and test green"),
            ]
            store = StateStore(root / "state.sqlite3")
            actor = ContextCapturingActor(decisions)
            try:
                result = AgentRunner(
                    provider=fixture_scope.bind_provider(actor),
                    runtime=ToolRuntime(root, allow_commands=True),
                    store=store,
                    fixture_scope=fixture_scope,
                ).run(spec)
                declared_ids = {
                    invocation["invocation_id"]
                    for invocation in store.tool_invocations(result.run_id)
                    if invocation["correlation_id"] == "declared:V1"
                }
                declared_observations = [
                    event["payload"]
                    for event in store.events(result.run_id)
                    if event["event_type"] == "OBSERVATION"
                    and event["payload"]["invocation_id"] in declared_ids
                ]
            finally:
                store.close()

        # Core-declared checks require a Windows Job Object. Keep every shared
        # assertion and exercise the explicit fail-closed refusal elsewhere.
        self.assertEqual(len(declared_observations), 1, declared_observations)
        declared_result = declared_observations[0]["data"]["results"][0]
        if ISOLATION_SUPPORTED:
            self.assertEqual(declared_result["status"], "SUCCEEDED", declared_result)
            self.assertEqual(result.terminal_status, "DONE", result.summary)
            self.assertEqual(result.summary, "verified")
        else:
            self.assertEqual(declared_result["status"], "DENIED", declared_result)
            self.assertEqual(declared_result["error_class"], "POLICY_DENIED")
            self.assertIn("NOT_SUPPORTED", declared_result["data"]["message"])
            self.assertIsNone(declared_result["exit_code"])
            self.assertEqual(result.terminal_status, "BLOCKED", result.summary)

        # --- gate behaviour ---------------------------------------------------
        actionability = result.metrics["actionability"]
        self.assertEqual(actionability["gated_reads_denied"], 1)
        self.assertGreaterEqual(actionability["read_only_streak_max"], 10)
        # PW-3.4b (2026-11-02 owner ruling, commit 6370afd): denied turn 11 does not consume state.tool_calls (10 + 0 + 1 + 1 = 12)
        self.assertEqual(actionability["first_progress_at_tool"], 12)
        # the final progress event is the passing test run (turn 15)
        self.assertEqual(actionability["last_progress_kind"], "test")

        # --- context invariants across every turn -----------------------------
        contexts = actor.contexts
        self.assertGreaterEqual(len(contexts), 16)
        z0 = wire_bytes(contexts[0], "Z0")
        z1 = wire_bytes(contexts[0], "Z1")
        for index, context in enumerate(contexts):
            z4 = zone(context, "Z4")
            self.assertTrue(z4.get("task_intent"), f"turn {index}: task intent missing")
            self.assertEqual(wire_bytes(context, "Z0"), z0, f"turn {index}: Z0 prefix moved")
            self.assertEqual(wire_bytes(context, "Z1"), z1, f"turn {index}: Z1 prefix moved")
            if index in (1, 2):
                # before the drift threshold the block must be absent
                self.assertNotIn("actionability", z4, f"turn {index}: block too early")
            if index == 13:
                # the turn right after the edit: counters reset, block gone
                self.assertNotIn("actionability", z4, "turn after edit still shows the drift block")

        # turn 4 (index 3, after 3 reads) must already carry the block
        self.assertIn("actionability", zone(contexts[3], "Z4"))
        # from turn 1 the unmet criteria are the machine-generated checklist
        first_obligations = zone(contexts[0], "Z4").get("unresolved_obligations", [])
        self.assertTrue(any(item.startswith("criterion C1: pending") for item in first_obligations))
        # the drift turns keep it visible (uncapped)
        for index in (5, 8, 11):
            self.assertIn("actionability", zone(contexts[index], "Z4"))
        # the failing test run enters the obligations ledger of the next turn
        obligations_after_failure = zone(contexts[14], "Z4").get("unresolved_obligations", [])
        self.assertTrue(any("TEST_FAILED" in item for item in obligations_after_failure))
        # the declared unknown is machine-recorded
        # (state snapshot assertion lives in test_g7_discipline; here the gate
        # counters above already pin the admission path)


if __name__ == "__main__":
    unittest.main()
