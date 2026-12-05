"""PC-04 locks: the G7 ``BLOCKING_UNKNOWN:`` escape hatch must be honestly
representable through EVERY supported Actor tool-call response path.

Evidence base: DF-01_ATTEMPT_2C ended BLOCKED with "repeated failure without new
evidence" after 3 ACTIONABILITY_GATE denials, with ``rationale_length = 0`` and
``BLOCKING_UNKNOWN`` count 0 on all 19 turns. Post-run forensics (read-only)
found a static contract contradiction, independent of any provider choice:

- ``runner.py:497`` advertises option (C) -- "retry this read with a one-line
  rationale starting 'BLOCKING_UNKNOWN:'" -- enforced at ``runner.py:468-472``;
- the system prompt actually sent in that run (hash-verified: the rendered
  system message hashes to the persisted ``system_prompt_hash``) forbade it at
  ``system-v0.2.md:11``: "Fields: exactly ``kind``, ``name``, ``args``. Do NOT
  add ``rationale`` ...";
- the native ``tool_calls`` decode path had no rationale channel at all.

This module pins the repair. It does NOT relabel 2C: the 2C block was not caused
by PC-04 (gate options A/B/D stayed live and unused), and this module does not
change that history.

What is locked here:

- ``ActorDecision`` already carries an OPTIONAL ``rationale`` -- no new core
  decision field was added;
- the JSON decision path transports it verbatim (it always could);
- the native ``tool_calls`` path now maps the assistant message text, which is
  the only carrier that path exposes, without interpreting it;
- the G7 gate still denies missing / empty / wrong-prefix / too-short /
  arbitrary rationales, on BOTH paths;
- the rendered system prompt no longer contradicts the gate.
"""

import json
import tempfile
import unittest
from pathlib import Path

from veritas import prerequisites
from veritas.contracts import ActorDecision, Criterion, ProviderResponse, TaskSpec
from veritas.owner_migration import DisposableFixtureScope
from veritas.provider import OpenAICompatibleProvider, ProviderError
from veritas.runner import READ_ONLY_HARD_GATE, AgentRunner
from veritas.store import StateStore
from veritas.tools import ToolRuntime

# One concrete unknown, long enough to satisfy the runner's minimum content
# requirement (>= 8 chars after the prefix). Used everywhere a VALID declaration
# is needed, so the tests differ only in the property under test.
VALID_RATIONALE = "BLOCKING_UNKNOWN: whether package.py defines VALUE or reads it"


def pc04_spec(root: str) -> TaskSpec:
    """The smallest spec that can reach the G7 read-only gate and be finished
    honestly on a file read."""
    return TaskSpec(
        task_id="pc04-blocking-unknown-carrier",
        repo_root=root,
        request="act on the repo instead of re-reading it",
        success_conditions=[Criterion(criterion_id="C1", description="acted", evidence_method="read_file")],
    )


def read(path: str = "README.md", rationale: str | None = None) -> ActorDecision:
    return ActorDecision(kind="tool_call", name="read_file", args={"path": path}, rationale=rationale)


class ScriptedActor:
    """Decision schedule player; each entry is an ActorDecision."""

    provider_id = "fixture"
    model_id = "pc04-scripted"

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


def run_fixture(tmp, actor):
    with DisposableFixtureScope() as fixture_scope:
        root = fixture_scope.root
        (root / "README.md").write_text("fixture\n", encoding="utf-8")
        (root / "package.py").write_text("VALUE = 1\n", encoding="utf-8")
        for index in range(READ_ONLY_HARD_GATE):
            (root / f"streak_{index}.md").write_text(f"streak {index}\n", encoding="utf-8")
        store = StateStore(root / "state.sqlite3")
        try:
            result = AgentRunner(
                provider=fixture_scope.bind_provider(actor),
                runtime=ToolRuntime(root),
                store=store,
                fixture_scope=fixture_scope,
            ).run(pc04_spec(str(root)))
            events = store.events(run_id=result.run_id)
        finally:
            store.close()
    return result, events


def observations(events):
    return [event["payload"] for event in events if event["event_type"] == "OBSERVATION"]


def denied_observations(events):
    return [payload for payload in observations(events) if payload.get("status") == "DENIED"]


def ten_ordinary_reads():
    """Exactly the streak the hard gate needs, with nothing declared.

    Each read targets a distinct path so the consecutive-identical-args
    doom-loop guard (threshold 3 on the same ``args_digest``) never fires
    before the G7 hard gate sees its full streak; every read stays an
    ordinary, undeclared read.
    """
    return [read(f"streak_{index}.md") for index in range(READ_ONLY_HARD_GATE)]


def fixture_stop():
    """Terminate the run cleanly once the targeted read has executed.

    The tool budget's closing turn cannot execute tools, so a repeating
    tail would eventually draw a BUDGET_FINAL_TURN denial; asking the
    operator ends the run without any denial observation.
    """
    return ActorDecision(kind="request_input", question="fixture: streak scenario complete")


def native_payload(content, path: str = "package.py", name: str = "read_file"):
    """The smallest representative NATIVE tool-call response.

    Mirrors the OpenAI-compatible shape the adapter's tool_calls branch reads:
    ``choices[0].message`` with both ``content`` and ``tool_calls``.
    """
    return {
        "choices": [
            {
                "finish_reason": "tool_calls",
                "message": {
                    "role": "assistant",
                    "content": content,
                    "tool_calls": [
                        {
                            "id": "call_pc04",
                            "type": "function",
                            "function": {"name": name, "arguments": json.dumps({"path": path})},
                        }
                    ],
                },
            }
        ]
    }


# ---------------------------------------------------------------------------
# §3 -- the contract already has the field
# ---------------------------------------------------------------------------


class ActorDecisionContractTests(unittest.TestCase):
    def test_rationale_is_an_optional_strict_string(self):
        field = ActorDecision.model_fields["rationale"]
        self.assertFalse(field.is_required())
        self.assertIsNone(field.default)
        self.assertIsNone(ActorDecision(kind="tool_call", name="read_file", args={"path": "x"}).rationale)
        self.assertEqual(read(rationale=VALID_RATIONALE).rationale, VALID_RATIONALE)

    def test_a_tool_call_still_cannot_carry_finish_or_input_fields(self):
        """The repair widened nothing: the other two fields stay forbidden."""
        for kwargs in ({"criterion_evidence_refs": {"C1": ["file:x"]}}, {"question": "why"}):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(Exception):
                    ActorDecision(kind="tool_call", name="read_file", args={"path": "x"}, **kwargs)

    def test_unknown_fields_are_still_rejected(self):
        with self.assertRaises(Exception):
            ActorDecision(kind="tool_call", name="read_file", args={"path": "x"}, hidden_rationale="sneaky")


# ---------------------------------------------------------------------------
# §10 -- JSON provider contract
# ---------------------------------------------------------------------------


class JsonDecisionContractTests(unittest.TestCase):
    def test_ordinary_tool_call_without_rationale_is_valid(self):
        body = json.dumps({"kind": "tool_call", "name": "read_file", "args": {"path": "a.md"}})
        decision = OpenAICompatibleProvider._decode_payload({"choices": [{"message": {"content": body}}]})
        self.assertEqual(decision.kind, "tool_call")
        self.assertIsNone(decision.rationale)

    def test_blocking_unknown_rationale_survives_the_json_path_exactly(self):
        body = json.dumps(
            {"kind": "tool_call", "name": "read_file", "args": {"path": "a.md"}, "rationale": VALID_RATIONALE}
        )
        decision = OpenAICompatibleProvider._decode_payload({"choices": [{"message": {"content": body}}]})
        self.assertEqual(decision.rationale, VALID_RATIONALE)

    def test_no_extra_field_is_accepted_beyond_the_contract(self):
        body = json.dumps(
            {"kind": "tool_call", "name": "read_file", "args": {"path": "a.md"}, "args_fingerprint": "smuggled"}
        )
        with self.assertRaises(ProviderError) as caught:
            OpenAICompatibleProvider._decode_payload({"choices": [{"message": {"content": body}}]})
        self.assertEqual(caught.exception.error_class, "response_contract")


# ---------------------------------------------------------------------------
# §11 -- native tool_calls contract (load-bearing)
# ---------------------------------------------------------------------------


class NativeToolCallCarrierTests(unittest.TestCase):
    def test_the_adapter_maps_the_assistant_text_to_rationale(self):
        decision = OpenAICompatibleProvider._decode_payload(native_payload(VALID_RATIONALE))
        self.assertEqual(decision.kind, "tool_call")
        self.assertEqual(decision.name, "read_file")
        self.assertEqual(decision.args, {"path": "package.py"})
        self.assertEqual(decision.rationale, VALID_RATIONALE)

    def test_a_native_call_without_text_keeps_rationale_none(self):
        for content in (None, "", "   "):
            with self.subTest(content=content):
                decision = OpenAICompatibleProvider._decode_payload(native_payload(content))
                self.assertIsNone(decision.rationale)

    def test_a_multimodal_content_list_is_read_as_text(self):
        payload = native_payload(None)
        payload["choices"][0]["message"]["content"] = [{"type": "text", "text": VALID_RATIONALE}]
        decision = OpenAICompatibleProvider._decode_payload(payload)
        self.assertEqual(decision.rationale, VALID_RATIONALE)

    def test_the_native_carrier_reaches_the_runner_and_admits_the_read(self):
        """End to end: provider response -> adapter -> ActorDecision.rationale ->
        runner -> the targeted read is ADMITTED and actually executes."""
        decision = OpenAICompatibleProvider._decode_payload(native_payload(VALID_RATIONALE))
        actor = ScriptedActor(ten_ordinary_reads() + [decision, fixture_stop()])
        with tempfile.TemporaryDirectory() as tmp:
            result, events = run_fixture(tmp, actor)

        self.assertEqual(result.metrics["actionability"]["gated_reads_denied"], 0)
        self.assertEqual(denied_observations(events), [])
        targeted = observations(events)[READ_ONLY_HARD_GATE]
        self.assertEqual(targeted["tool"], "read_file")
        self.assertEqual(targeted["status"], "SUCCEEDED")
        self.assertTrue(any(ref.startswith("file:package.py#") for ref in targeted["evidence_refs"]))


# ---------------------------------------------------------------------------
# §8 -- positive control
# ---------------------------------------------------------------------------


class PositiveControlTests(unittest.TestCase):
    def test_the_declared_read_past_the_gate_is_admitted_and_executes(self):
        actor = ScriptedActor(ten_ordinary_reads() + [read("package.py", VALID_RATIONALE), fixture_stop()])
        with tempfile.TemporaryDirectory() as tmp:
            result, events = run_fixture(tmp, actor)

        # the gate did not deny anything, and nothing else turned the read into
        # a refusal either: it is a real SUCCEEDED observation with evidence
        self.assertEqual(result.metrics["actionability"]["gated_reads_denied"], 0)
        self.assertEqual(denied_observations(events), [])
        targeted = observations(events)[READ_ONLY_HARD_GATE]
        self.assertEqual(targeted["status"], "SUCCEEDED")
        self.assertTrue(any(ref.startswith("file:package.py#") for ref in targeted["evidence_refs"]))

    def test_the_declared_unknown_is_recorded_as_exploration_context(self):
        actor = ScriptedActor(ten_ordinary_reads() + [read("package.py", VALID_RATIONALE)], tail=read("package.py", VALID_RATIONALE))
        with tempfile.TemporaryDirectory() as tmp:
            _, events = run_fixture(tmp, actor)
        states = [event["payload"] for event in events if event["event_type"] == "STATE"]
        known_risks = states[-1].get("known_risks", [])
        self.assertTrue(any(note.startswith("BLOCKING_UNKNOWN:") for note in known_risks), known_risks)

    def test_the_minimum_content_boundary_is_exact(self):
        """8 characters after the prefix admit; 7 do not. Stated at the boundary
        so an off-by-one in the gate cannot pass silently."""
        admitted = read("package.py", "BLOCKING_UNKNOWN: 12345678")
        refused = read("package.py", "BLOCKING_UNKNOWN: 1234567")
        self.assertGreaterEqual(len("12345678"), 8)
        self.assertLess(len("1234567"), 8)

        with tempfile.TemporaryDirectory() as tmp:
            result, events = run_fixture(tmp, ScriptedActor(ten_ordinary_reads() + [admitted, fixture_stop()]))
        self.assertEqual(result.metrics["actionability"]["gated_reads_denied"], 0)
        self.assertEqual(denied_observations(events), [])

        with tempfile.TemporaryDirectory() as tmp:
            result, events = run_fixture(tmp, ScriptedActor(ten_ordinary_reads() + [refused], tail=refused))
        self.assertEqual(observations(events)[READ_ONLY_HARD_GATE]["status"], "DENIED")
        self.assertGreaterEqual(result.metrics["actionability"]["gated_reads_denied"], 1)


# ---------------------------------------------------------------------------
# §9 -- negative controls
# ---------------------------------------------------------------------------


class NegativeControlTests(unittest.TestCase):
    def _gate_denies(self, candidate: ActorDecision) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result, events = run_fixture(tmp, ScriptedActor(ten_ordinary_reads() + [candidate], tail=candidate))
        obs = observations(events)
        # the candidate is the FIRST call past the hard gate: it must be refused
        refused = obs[READ_ONLY_HARD_GATE]
        self.assertEqual(refused["tool"], "read_file")
        self.assertEqual(refused["status"], "DENIED")
        self.assertEqual(refused["error_class"], "ACTIONABILITY_GATE")
        # the refusal is honest: the read never reached the runtime
        self.assertFalse(any(ref.startswith("file:package.py#") for ref in refused["evidence_refs"]))
        # and nothing in this run was admitted past the gate
        self.assertGreaterEqual(result.metrics["actionability"]["gated_reads_denied"], 1)
        self.assertTrue(all(payload["status"] == "DENIED" for payload in obs[READ_ONLY_HARD_GATE:]))

    def test_missing_rationale_is_denied(self):
        self._gate_denies(read("package.py", None))

    def test_empty_rationale_is_denied(self):
        self._gate_denies(read("package.py", ""))

    def test_whitespace_only_rationale_is_denied(self):
        self._gate_denies(read("package.py", "   \n  "))

    def test_wrong_prefix_is_denied(self):
        self._gate_denies(read("package.py", "UNKNOWN: whether package.py defines VALUE or reads it"))

    def test_insufficient_specific_content_is_denied(self):
        self._gate_denies(read("package.py", "BLOCKING_UNKNOWN:"))

    def test_arbitrary_rationale_text_cannot_bypass_the_gate(self):
        for text in (
            "I think this file probably contains the answer",
            "exploring further before acting",
            "BLOCKING_UNKNOWN",  # the bare token, no colon
        ):
            with self.subTest(text=text):
                self._gate_denies(read("package.py", text))

    def test_arbitrary_native_text_cannot_bypass_the_gate(self):
        """The new native carrier must not become a bypass: ordinary assistant
        chatter is transported, and the gate still refuses it."""
        decision = OpenAICompatibleProvider._decode_payload(native_payload("Let me take a look at that file."))
        self.assertEqual(decision.rationale, "Let me take a look at that file.")
        with tempfile.TemporaryDirectory() as tmp:
            result, events = run_fixture(tmp, ScriptedActor(ten_ordinary_reads() + [decision], tail=decision))
        self.assertEqual(observations(events)[READ_ONLY_HARD_GATE]["status"], "DENIED")
        self.assertGreaterEqual(result.metrics["actionability"]["gated_reads_denied"], 1)


# ---------------------------------------------------------------------------
# §12 -- system prompt consistency
# ---------------------------------------------------------------------------


class SystemPromptConsistencyTests(unittest.TestCase):
    def _rendered_system_message(self) -> str:
        provider = OpenAICompatibleProvider(
            system_prompt=prerequisites.system_prompt_text(),
            base_url="http://127.0.0.1:1",
            model="fixture-model",
        )
        return provider.system_message()

    def test_the_global_prohibition_is_gone(self):
        text = self._rendered_system_message()
        self.assertNotIn("Do NOT add `rationale`", text)
        self.assertNotIn("Fields: exactly `kind`, `name`, `args`", text)

    def test_the_prompt_states_the_escape_hatch_accurately(self):
        text = self._rendered_system_message()
        self.assertIn("BLOCKING_UNKNOWN:", text)
        # optional, and normally omitted -- the ordinary tool call stays minimal
        self.assertIn("optional", text)
        self.assertIn("normally omitted", text)

    def test_the_rationale_is_declared_as_operational_not_private_reasoning(self):
        text = self._rendered_system_message()
        self.assertIn("never private reasoning", text)

    def test_the_gate_and_the_prompt_agree_on_the_literal_token(self):
        """The token the runner enforces is the token the prompt advertises."""
        from veritas.runner import BLOCKING_UNKNOWN_PREFIX

        self.assertIn(BLOCKING_UNKNOWN_PREFIX, self._rendered_system_message())
        self.assertIn(BLOCKING_UNKNOWN_PREFIX, prerequisites.system_prompt_text())


if __name__ == "__main__":
    unittest.main()
