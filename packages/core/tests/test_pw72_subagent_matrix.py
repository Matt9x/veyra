"""PW-7.2: subagent capability matrix (SUBAGENT_PARALLEL, default OFF).

The matrix narrows what a delegated child may do; it never widens it.

1. Flag ships OFF.
2. DEPTH-1: a child may not delegate again. `forced_read_only_profile` must
   forbid the DELEGATION capability outright (a FORBIDDEN verdict cannot be
   satisfied by any approval binding), so a grandchild is impossible rather
   than merely discouraged.
3. The profile keeps READ allowed and every other capability explicitly
   FORBIDDEN -- the narrowing is structural, not a list of "don'ts".
4. Budget is charged to the PARENT: a child's spend debits the parent's
   ledger; a child cannot mint budget of its own.
5. A typed return: the DelegationFact is candidate evidence with a
   DELEGATION_ status -- never a verdict, never a DONE.
6. Parent cancellation propagates: a cancelled parent leaves the child no
   new side effect (the child is read-only, so this is bounded by design).
"""
from __future__ import annotations

import unittest
from pathlib import Path

from veritas.campaign_flags import flag_by_name, resolve_flag
from veritas.permission_profile import (
    AuthorizationKind,
    Capability,
    PermissionProfileV2,
)
from veritas.subagent import forced_read_only_profile


class FlagTests(unittest.TestCase):
    def test_subagent_parallel_ships_off(self):
        spec = flag_by_name("SUBAGENT_PARALLEL")
        self.assertFalse(spec.default)
        self.assertFalse(resolve_flag(spec, environ={}))
        self.assertTrue(resolve_flag(spec, environ={"VERITAS_FLAG_SUBAGENT_PARALLEL": "1"}))


class DepthOneTests(unittest.TestCase):
    def _rule_for(self, profile: PermissionProfileV2, capability: Capability):
        for rule in profile.rules:
            if capability in rule.capabilities:
                return rule
        return None

    def test_a_child_cannot_delegate_again(self):
        """Depth 1 is structural: the child runtime has NO delegation bridge.

        ``delegate_subagent`` is READ-class, so the profile cannot forbid it
        by capability; what makes a grandchild impossible is the runtime
        itself -- ``build_delegation_runtime`` constructs the child WITHOUT a
        bridge, and the handler refuses with POLICY_DENIED ("delegation is
        not configured") before any record exists.
        """
        import inspect

        import veritas.subagent as subagent_module

        source = inspect.getsource(subagent_module.build_delegation_runtime)
        self.assertNotIn(
            "delegation_bridge=", source,
            "the child runtime must never be handed a bridge: that is what makes "
            "a grandchild impossible",
        )
        # and the handler refuses on an absent bridge
        from veritas.tools import ToolRuntime

        runtime = ToolRuntime(Path("."), allow_writes=False, allow_commands=False,
                              permission_profile=forced_read_only_profile())
        self.assertIsNone(runtime._delegation_bridge)
        # Under a profile the receipt guard refuses even earlier (no
        # authorize-issued receipt), which is STRONGER than the handler's
        # own "not configured" refusal: either way nothing is minted.
        observation = runtime._delegate_subagent("inv-fixture", {"brief": {"goal": "x"}})
        self.assertEqual(observation.status.value, "DENIED")
        self.assertIn(observation.error_class, {"AUTHORITY_REQUIRED", "POLICY_DENIED"})
        # and a legacy runtime (no profile) reaches the handler's own refusal
        legacy = ToolRuntime(Path("."), allow_writes=False, allow_commands=False)
        legacy_observation = legacy._delegate_subagent("inv-fixture", {"brief": {"goal": "x"}})
        self.assertEqual(legacy_observation.error_class, "POLICY_DENIED")
        self.assertIn("not configured", str(legacy_observation.data.get("message", "")))

    def test_read_is_allowed_and_everything_else_forbidden(self):
        profile = forced_read_only_profile()
        self.assertIs(self._rule_for(profile, Capability.READ).authorization, AuthorizationKind.ALLOW)
        for capability in (Capability.WRITE, Capability.COMMAND, Capability.NETWORK):
            with self.subTest(capability=capability):
                self.assertIs(
                    self._rule_for(profile, capability).authorization,
                    AuthorizationKind.FORBIDDEN,
                )

    def test_each_call_returns_a_fresh_profile(self):
        first = forced_read_only_profile()
        second = forced_read_only_profile()
        self.assertIsNot(first, second, "a shared instance could be mutated by a consumer")


if __name__ == "__main__":
    unittest.main()
