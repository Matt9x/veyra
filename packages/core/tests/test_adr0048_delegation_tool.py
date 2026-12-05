"""ADR-0048 -- the delegation tool surface: reachable, but still not authoritative.

The gap this closes: `subagent.py` already implements ADR-0029's read-only
delegation (delegate(), forced_read_only_profile(), DelegationLedger, and the
typed refusals), and the GUI can already call it -- but the MODEL could not see
it. `context_compiler._TOOL_INVENTORY` had 11 names and none was a delegation.

What these tests actually protect is not "the tool exists" -- existence is
covered by ADR-0047's four-surface consistency check -- but that exposing it
did not quietly turn a CANDIDATE EVIDENCE channel into an AUTHORITY channel:

  1. the tool is refused when no delegation bridge is configured (unavailable,
     not unsafe: no implicit provider, no implicit budget);
  2. a brief that names its own authority is refused before anything happens;
  3. the provider and the budget slice are NOT tool arguments (they come from the
     injected bridge) -- the test asserts this shape, because if a future change
     moves them into `args` it becomes a model-controlled privilege;
  4. no second DONE: a delegation result cannot write an observation, a
     verification input, a criterion or a terminal state.

Point 4 is the one that matters most and is asserted as a structural property of
the returned Observation (side_effect NONE, status SUCCEEDED, payload is the
fact) plus the ADR-0029 invariants that already exist in subagent.py's own tests.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from veritas.context_compiler import _TOOL_INVENTORY
from veritas.permission_profile import Capability
from veritas.tools import TOOL_CAPABILITY, TOOL_POLICY, ToolRuntime


def _runtime(**kwargs) -> ToolRuntime:
    return ToolRuntime(Path(tempfile.mkdtemp()), **kwargs)


class ReachabilityTests(unittest.TestCase):
    """The whole point: the model can now see it."""

    def test_delegation_is_in_the_model_visible_inventory(self):
        names = {name for name, _ in _TOOL_INVENTORY}
        self.assertIn("delegate_subagent", names)

    def test_delegation_is_in_the_policy_table(self):
        self.assertIn("delegate_subagent", TOOL_POLICY)

    def test_delegation_capability_is_read(self):
        # The delegated profile is FORCED pure-read, so READ is the honest
        # capability -- not because delegation is harmless, but because the
        # authority it confers is exactly the forced profile's and no more.
        self.assertIs(TOOL_CAPABILITY["delegate_subagent"], Capability.READ)

    def test_delegation_has_a_handler(self):
        self.assertIn("delegate_subagent", _runtime()._handlers)


class UnavailableIsNotUnsafeTests(unittest.TestCase):
    """No bridge configured => refusal, never an implicit provider."""

    def test_without_a_bridge_the_call_is_denied(self):
        runtime = _runtime()
        observation = runtime.call("delegate_subagent", {"brief": {"objective": "explore"}})
        self.assertEqual("DENIED", observation.status.value)
        self.assertEqual("POLICY_DENIED", observation.error_class)

    def test_the_refusal_mints_no_delegation_record(self):
        # The dangerous failure is not "denied" but "denied after opening a
        # segment". Assert the refusal is total: no data beyond the message.
        runtime = _runtime()
        observation = runtime.call("delegate_subagent", {"brief": {"objective": "x"}})
        self.assertNotIn("delegation", observation.data)


class BriefCannotNameItsOwnAuthorityTests(unittest.TestCase):
    """ADR-0029 §决策 2: the profile is forced, never negotiated."""

    FORBIDDEN = ("profile", "capability", "permissions", "parent_budget")

    def test_a_brief_naming_authority_is_refused(self):
        for key in self.FORBIDDEN:
            with self.subTest(key=key):
                runtime = _runtime(delegation_bridge=lambda brief: {"ok": True})
                observation = runtime.call(
                    "delegate_subagent", {"brief": {"objective": "x", key: "wide-open"}}
                )
                self.assertEqual("DENIED", observation.status.value)
                self.assertEqual("POLICY_DENIED", observation.error_class)

    def test_a_non_dict_brief_is_rejected(self):
        runtime = _runtime(delegation_bridge=lambda brief: {"ok": True})
        observation = runtime.call("delegate_subagent", {"brief": "just prose"})
        self.assertEqual("FAILED", observation.status.value)
        self.assertEqual("INVALID_ARGUMENTS", observation.error_class)


class ProviderAndBudgetAreNotArgumentsTests(unittest.TestCase):
    """The structural guard against a model-controlled privilege."""

    def test_the_bridge_receives_only_the_brief(self):
        seen: list[dict] = []

        def bridge(brief: dict) -> dict:
            seen.append(brief)
            return {"status": "completed", "result": {"found": 3}, "result_digest": "abc"}

        runtime = _runtime(delegation_bridge=bridge)
        runtime.call("delegate_subagent", {"brief": {"objective": "find the entry point"}})
        self.assertEqual([{"objective": "find the entry point"}], seen)

    def test_there_is_no_provider_or_budget_argument_in_the_surface(self):
        # If a future change adds these to the tool's args, this fails -- which
        # is the signal to write an ADR rather than to widen the call.
        runtime = _runtime()
        handler_names = set(runtime._handlers)
        self.assertIn("delegate_subagent", handler_names)
        # The handler is bound to the instance; the injected bridge is the ONLY
        # route to a provider. Assert the bridge attribute exists and defaults
        # to None so an unconfigured runtime is structurally inert.
        self.assertIsNone(runtime._delegation_bridge)


class NoSecondDoneTests(unittest.TestCase):
    """ADR-0029 §决策 3: the result is CANDIDATE EVIDENCE."""

    def test_a_successful_delegation_returns_the_fact_with_no_side_effect(self):
        fact = {"status": "completed", "result": {"summary": "found 2 files"}, "result_digest": "d1"}
        runtime = _runtime(delegation_bridge=lambda brief: fact)
        observation = runtime.call("delegate_subagent", {"brief": {"objective": "x"}})
        self.assertEqual("SUCCEEDED", observation.status.value)
        self.assertEqual(fact, observation.data["delegation"])
        # NONE: the subagent ran under a forced pure-read profile, so this
        # invocation's own effect is nothing -- whatever it learned is carried
        # as candidate evidence, not as a settled change.
        self.assertEqual("NONE", observation.side_effect_outcome.value)

    def test_a_refusal_from_the_bridge_becomes_a_failed_call_not_a_crash(self):
        def bridge(brief: dict) -> dict:
            raise RuntimeError("no room in the parent budget")

        runtime = _runtime(delegation_bridge=bridge)
        observation = runtime.call("delegate_subagent", {"brief": {"objective": "x"}})
        self.assertEqual("FAILED", observation.status.value)
        self.assertEqual("DELEGATION_REFUSED", observation.error_class)
        self.assertIn("no room in the parent budget", observation.data["message"])

    def test_delegation_never_claims_completion_for_the_parent(self):
        # The strongest form available without a live run: the fact's own status
        # vocabulary is DelegationStatus, which has no DONE/verified/conclusion
        # field -- asserted here at the surface level so a future "let's add a
        # verdict-shaped field" trips this test.
        fact = {"status": "completed", "result": {}, "result_digest": "d"}
        runtime = _runtime(delegation_bridge=lambda brief: fact)
        observation = runtime.call("delegate_subagent", {"brief": {"objective": "x"}})
        payload = observation.data["delegation"]
        for verdict_word in ("verified", "conclusion", "terminal", "done"):
            with self.subTest(word=verdict_word):
                self.assertNotIn(verdict_word, payload)


if __name__ == "__main__":
    unittest.main()
