"""DD1 -- the `workspace-write` permission preset.

The preset exists so the GUI's 权限与沙箱 setting has a named, testable starting point
instead of the bridge layer assembling rules inline (DD1 §7.1: "复用 PermissionProfileV2：
读全开、写 prompt/allow 可配、命令按前缀规则").

What these assertions hold, and why each one is here:

* **NETWORK stays fail-closed.** The default has no network rule and `evaluate` denies an
  unmatched NETWORK request (`REASON_NETWORK_DEFAULT_DENIED`). A named safety preset that
  quietly *widened* the default would be worse than no preset, so this is asserted rather
  than assumed -- and it is asserted for the allow-write variant too.
* **A command allow-list must actually allow.** The first draft of the preset emitted a
  catch-all `PROMPT` rule for COMMAND after the allow-list rule; because the evaluator
  resolves multiple matches by STRICTEST WINS, every allow-listed command came back
  `prompt`. The rule matched and the decision came from somewhere else, which is the kind
  of defect that survives review. `test_an_allowlisted_command_is_allowed` is the control
  that catches it.
* **The prefix boundary is a boundary.** `command/git` must not cover `command/gitlab`;
  the allow-list reuses the module's separator-aware prefix match, and a raw `startswith`
  would fail this.
* **`protected_paths` forbids, it does not scope.** `resource_matches_scope` treats
  `workspace_roots` and `protected_paths` as one OR-set for matching, so putting a
  sensitive subtree in a rule's scope *widens* that rule. The preset therefore emits a
  separate FORBIDDEN rule, and the tests below pin both halves: the subtree is forbidden,
  and it stays forbidden when the caller has opted into unattended writes.
"""

from __future__ import annotations

import unittest

from veritas.permission_profile import (
    AuthorizationKind,
    AuthorizationOutcome,
    Capability,
    REASON_NETWORK_DEFAULT_DENIED,
    WORKSPACE_WRITE_POLICY_VERSION,
    evaluate,
    workspace_write_profile,
)

WORKSPACE = "C:/work/proj"


class WorkspaceWritePresetTests(unittest.TestCase):
    def setUp(self) -> None:
        self.profile = workspace_write_profile(WORKSPACE)

    def outcome(self, capability: Capability, resource: str | None):
        return evaluate(self.profile, capability, resource)

    # -- read: open ---------------------------------------------------------------

    def test_read_is_allowed_without_a_prompt(self) -> None:
        self.assertIs(self.outcome(Capability.READ, None).outcome, AuthorizationOutcome.ALLOW)
        self.assertIs(
            self.outcome(Capability.READ, f"{WORKSPACE}/a.py").outcome,
            AuthorizationOutcome.ALLOW,
        )

    # -- write: prompt by default, allow on request --------------------------------

    def test_write_prompts_by_default_inside_the_workspace(self) -> None:
        decision = self.outcome(Capability.WRITE, f"{WORKSPACE}/a.py")
        self.assertIs(decision.outcome, AuthorizationOutcome.PROMPT)
        self.assertEqual(decision.matched_rule_id, "workspace-write-authorized")

    def test_write_can_be_allowed_when_the_caller_holds_an_approval(self) -> None:
        allowed = workspace_write_profile(WORKSPACE, allow_writes_without_prompt=True)
        self.assertIs(
            evaluate(allowed, Capability.WRITE, f"{WORKSPACE}/a.py").outcome,
            AuthorizationOutcome.ALLOW,
        )
        # A different rule set must not share the default preset's identity.
        self.assertNotEqual(allowed.binding_hash, self.profile.binding_hash)

    def test_a_write_outside_the_workspace_does_not_inherit_the_rule(self) -> None:
        """The scoped rule covers the workspace; elsewhere falls to the default."""
        decision = self.outcome(Capability.WRITE, "C:/somewhere/else/x.py")
        self.assertIsNot(decision.outcome, AuthorizationOutcome.ALLOW)
        self.assertIsNone(decision.matched_rule_id)

    # -- the control that caught the catch-all defect -------------------------------

    def test_an_allowlisted_command_is_allowed(self) -> None:
        """A catch-all PROMPT rule would silently downgrade this to `prompt`."""
        decision = self.outcome(Capability.COMMAND, "command/git")
        self.assertIs(decision.outcome, AuthorizationOutcome.ALLOW)
        self.assertEqual(decision.matched_rule_id, "workspace-command-allowlisted")

    def test_a_command_outside_the_allowlist_prompts(self) -> None:
        decision = self.outcome(Capability.COMMAND, "command/rm")
        self.assertIs(decision.outcome, AuthorizationOutcome.PROMPT)
        self.assertIsNone(decision.matched_rule_id, "unmatched command uses the safe default")

    def test_the_prefix_match_is_a_boundary_not_a_raw_startswith(self) -> None:
        """`command/git` allows `git status` but must not allow `gitlab`."""
        self.assertIs(
            self.outcome(Capability.COMMAND, "command/git/status").outcome,
            AuthorizationOutcome.ALLOW,
        )
        self.assertIsNot(
            self.outcome(Capability.COMMAND, "command/gitlab").outcome,
            AuthorizationOutcome.ALLOW,
        )

    def test_the_allowlist_is_configurable_and_the_default_is_not_bypassed(self) -> None:
        tightened = workspace_write_profile(WORKSPACE, allowed_commands=("git",))
        self.assertIs(
            evaluate(tightened, Capability.COMMAND, "command/git").outcome,
            AuthorizationOutcome.ALLOW,
        )
        self.assertIsNot(
            evaluate(tightened, Capability.COMMAND, "command/python").outcome,
            AuthorizationOutcome.ALLOW,
        )

    # -- spawn vs command: distinct capabilities ------------------------------------

    def test_spawn_process_is_its_own_capability(self) -> None:
        self.assertIs(
            self.outcome(Capability.SPAWN_PROCESS, None).outcome, AuthorizationOutcome.PROMPT
        )

    # -- network stays fail-closed --------------------------------------------------

    def test_network_is_denied_by_the_default_and_never_widened(self) -> None:
        for profile in (
            self.profile,
            workspace_write_profile(WORKSPACE, allow_writes_without_prompt=True),
        ):
            decision = evaluate(profile, Capability.NETWORK, "https://example.com")
            self.assertIs(decision.outcome, AuthorizationOutcome.DENIED)
            self.assertEqual(decision.reason, REASON_NETWORK_DEFAULT_DENIED)

    # -- protected paths ------------------------------------------------------------

    def test_a_protected_path_is_forbidden_not_merely_prompted(self) -> None:
        guarded = workspace_write_profile(WORKSPACE, protected_paths=[f"{WORKSPACE}/secrets"])
        self.assertIs(
            evaluate(guarded, Capability.WRITE, f"{WORKSPACE}/a.py").outcome,
            AuthorizationOutcome.PROMPT,
        )
        self.assertIs(
            evaluate(guarded, Capability.WRITE, f"{WORKSPACE}/secrets/k.pem").outcome,
            AuthorizationOutcome.FORBIDDEN,
        )

    def test_a_protected_path_stays_forbidden_when_writes_are_unattended(self) -> None:
        """A FORBIDDEN verdict cannot be satisfied by an approval binding, so it always wins."""
        guarded = workspace_write_profile(
            WORKSPACE,
            allow_writes_without_prompt=True,
            protected_paths=[f"{WORKSPACE}/secrets"],
        )
        self.assertIs(
            evaluate(guarded, Capability.WRITE, f"{WORKSPACE}/a.py").outcome,
            AuthorizationOutcome.ALLOW,
        )
        self.assertIs(
            evaluate(guarded, Capability.WRITE, f"{WORKSPACE}/secrets/k.pem").outcome,
            AuthorizationOutcome.FORBIDDEN,
        )

    # -- identity and freshness -----------------------------------------------------

    def test_the_profile_declares_its_own_policy_version(self) -> None:
        self.assertEqual(self.profile.policy_version, WORKSPACE_WRITE_POLICY_VERSION)

    def test_each_call_returns_a_fresh_instance(self) -> None:
        """Mutating one preset must not change another's binding hash."""
        first = workspace_write_profile(WORKSPACE)
        second = workspace_write_profile(WORKSPACE)
        self.assertEqual(first.binding_hash, second.binding_hash)
        first.rules.append(
            first.rules[0].model_copy(update={"id": "injected-by-a-caller"})
        )
        self.assertNotEqual(first.binding_hash, second.binding_hash)

    def test_a_rule_that_would_widen_writes_is_absent_by_construction(self) -> None:
        """No write rule is unscoped: every write rule names a path."""
        for rule in self.profile.rules:
            if Capability.WRITE not in rule.capabilities:
                continue
            self.assertIsNotNone(rule.resource_scope, rule.id)
            self.assertTrue(rule.resource_scope.workspace_roots, rule.id)
            self.assertIsNot(rule.authorization, AuthorizationKind.ALLOW, rule.id)


if __name__ == "__main__":
    unittest.main()
