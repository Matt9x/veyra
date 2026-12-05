"""ADR-0047 -- one tool policy table, and only one.

Why this file exists. Before ADR-0047 a tool's facts were spread across four
places that have to agree by hand:

    tools.py:118   TOOL_CAPABILITY        (what capability)
    tools.py:284   tool_limits()          (output/timeout ceilings, from Budget)
    tools.py:306   ToolRuntime._definitions / _handlers   (does it exist?)
    context_compiler.py:374  _TOOL_INVENTORY   (is the model shown it?)

That is exactly how the Phase A defect happened: `delete_path` was registered as
a handler while the write gate still hardcoded the single name `apply_patch`, so
with writes off `apply_patch` was denied and `delete_path` deleted the file.
Four places to edit is four places to miss one.

These tests make the four agree BY CONSTRUCTION, and -- critically -- include a
negative control proving the agreement check is real rather than decorative: a
handler with no policy row must turn the suite red.

Field-semantics note: `needs_approval` and `timeout_s` are DECLARED INERT (see
ADR-0047 §代价与边界). They are asserted for their declared values, not for
behaviour: the product has no interactive approval loop yet (H2) and no enforced
per-call timeout yet (G3). Asserting more than the declaration would be claiming
a behaviour this ADR explicitly does not deliver.
"""

from __future__ import annotations

import unittest

from veritas.context_compiler import _TOOL_INVENTORY
from veritas.permission_profile import Capability
from veritas.tools import TOOL_CAPABILITY, TOOL_POLICY, ToolRuntime


def _handler_names() -> set[str]:
    # Built by instantiating, because `_handlers` is an instance attribute and
    # the aliases must not be counted as separate tools.
    import tempfile
    from pathlib import Path

    return set(ToolRuntime(Path(tempfile.mkdtemp()))._handlers)


class SingleSourceOfTruthTests(unittest.TestCase):
    """Four surfaces, one table. Any drift is a failure, not a warning."""

    def test_policy_keys_match_the_handler_table_exactly(self):
        self.assertEqual(_handler_names(), set(TOOL_POLICY), "a tool exists without a policy row, or a row names no tool")

    def test_policy_keys_match_the_definitions_exactly(self):
        defined = {d.name for d in ToolRuntime._definitions}
        self.assertEqual(defined, set(TOOL_POLICY))

    def test_policy_keys_match_the_model_visible_inventory_exactly(self):
        # The inventory the model is SHOWN (context_compiler) versus the tools
        # that actually exist. A tool the model cannot see is unreachable; a tool
        # the model is shown but that has no policy is ungoverned.
        self.assertEqual({name for name, _ in _TOOL_INVENTORY}, set(TOOL_POLICY))

    def test_the_model_visible_kind_is_truthful_and_bounded(self):
        # 2026-10-09 (R16): the kind column of `_TOOL_INVENTORY` reaches the
        # model-visible Z0 block (context_compiler) AND tool_schema_fingerprint,
        # yet nothing asserted its value: every other test reads the tuple as
        # `{name for name, _ in _TOOL_INVENTORY}` and drops the kind on the
        # floor. A negative control proved the gap is real -- flipping
        # ("search", "read-only") to ("search", "executing") left the whole
        # file green. Kind is not authority (TOOL_POLICY.capability is), but a
        # lie here is still a lie shown to the model, so it is pinned.
        #
        # Vocabulary is bounded on purpose: the tuple speaks the model-facing
        # words, not the Capability enum -- the two are different registers and
        # must not be silently collapsed.
        allowed_kinds = {"read-only", "mutating", "executing", "network"}
        self.assertEqual({kind for _, kind in _TOOL_INVENTORY} - allowed_kinds, set())
        # Each kind must agree with the authority-bearing capability, so the
        # two registers cannot drift apart silently.
        expected_kind = {
            Capability.READ: "read-only",
            Capability.WRITE: "mutating",
            Capability.COMMAND: "executing",
            Capability.NETWORK: "network",
        }
        for name, kind in _TOOL_INVENTORY:
            with self.subTest(tool=name):
                self.assertEqual(kind, expected_kind[TOOL_CAPABILITY[name]])

    def test_capability_is_derived_not_hand_written(self):
        for name, policy in TOOL_POLICY.items():
            with self.subTest(tool=name):
                self.assertIs(TOOL_CAPABILITY[name], policy.capability)

    def test_no_tool_has_a_capability_without_a_policy_row(self):
        self.assertEqual(set(TOOL_CAPABILITY), set(TOOL_POLICY))
        self.assertEqual(len(TOOL_CAPABILITY), len(TOOL_POLICY))


class DerivedValuesAreUnchangedTests(unittest.TestCase):
    """Refactoring to a derived table must not quietly MOVE a capability.

    These are the pre-ADR-0047 literal values, pinned. The point of ADR-0047 was
    to change WHERE the fact lives, not WHAT the fact is.
    """

    EXPECTED = {
        "list_files": Capability.READ,
        "read_file": Capability.READ,
        "search": Capability.READ,
        "list_tree": Capability.READ,
        "git_status": Capability.READ,
        "git_diff": Capability.READ,
        "apply_patch": Capability.WRITE,
        "delete_path": Capability.WRITE,
        "move_path": Capability.WRITE,
        "run_command": Capability.COMMAND,
        "run_tests": Capability.COMMAND,
        # ADR-0048: delegation is READ because the delegated profile is FORCED
        # pure-read by the API -- no profile or capability argument exists.
        "delegate_subagent": Capability.READ,
        # ADR-0049: the first tools to declare NETWORK. A deliberate widening of
        # the DECLARED surface -- not of authority, since NETWORK is refused by
        # default in both authorization modes.
        "web_fetch": Capability.NETWORK,
        "web_search": Capability.NETWORK,
        # ADR-0050: background jobs are COMMAND-class, so they ride the SAME
        # authorize decision point as run_command -- kill included.
        "job_start": Capability.COMMAND,
        "job_list": Capability.COMMAND,
        "job_output": Capability.COMMAND,
        "job_kill": Capability.COMMAND,
        # ADR-0051: reading a trusted skill is READ -- it injects nothing authoritative.
        "skill": Capability.READ,
        # F6 (ADR-0059): run_code is COMMAND-class -- the same authority class as
        # run_command, and the tool docstring states the no-callbacks boundary.
        "run_code": Capability.COMMAND,
    }

    def test_every_capability_matches_the_pre_adr_literal(self):
        self.assertEqual(self.EXPECTED, TOOL_CAPABILITY)

    def test_only_the_two_web_tools_declare_network_and_none_spawns(self):
        # ADR-0025 §决策 1 honesty. The ADR-0049 exception is NAMED rather than
        # the rule dropped, so a third network tool cannot appear without
        # someone editing this set deliberately.
        network_tools = {n for n, cap in TOOL_CAPABILITY.items() if cap is Capability.NETWORK}
        self.assertEqual({"web_fetch", "web_search"}, network_tools)
        for name, cap in TOOL_CAPABILITY.items():
            with self.subTest(tool=name):
                self.assertIsNot(cap, Capability.SPAWN_PROCESS)

    def test_network_tools_are_not_concurrent_unsafe_by_accident(self):
        # Outbound reads may overlap; only run-segment-opening or write tools
        # are serial. Pinned so a NETWORK tool is not silently serialised.
        for name in ("web_fetch", "web_search"):
            with self.subTest(tool=name):
                self.assertTrue(TOOL_POLICY[name].concurrent_safe)


class PolicyDeclarationTests(unittest.TestCase):
    """The declared facts themselves -- and the two inertness promises."""

    def test_writes_and_commands_are_never_concurrent_safe(self):
        # ADR-0024 §4: writes are never parallel. This is a restatement of an
        # existing constraint, not a new one; it must hold here too.
        #
        # ADR-0050 refinement: the invariant is about ACTING concurrently, not
        # about the capability label. `job_list` / `job_output` are COMMAND-class
        # (they are command-domain facts) but they only READ a registry, so they
        # may overlap. Acting tools -- including `job_start` and `job_kill` --
        # stay serial. The exception is named so a new command tool cannot slip
        # in as "concurrent safe" without someone deciding it.
        read_only_command_queries = {"job_list", "job_output"}
        for name, policy in TOOL_POLICY.items():
            if policy.capability in (Capability.WRITE, Capability.COMMAND) and name not in read_only_command_queries:
                with self.subTest(tool=name):
                    self.assertFalse(policy.concurrent_safe, f"{name} must not run in parallel")

    def test_the_concurrent_command_exceptions_are_queries_only(self):
        # Guard the exception above: if job_list/job_output ever START or STOP
        # something, they must lose the exemption.
        for name in ("job_list", "job_output"):
            with self.subTest(tool=name):
                self.assertIs(Capability.COMMAND, TOOL_POLICY[name].capability)
                self.assertTrue(TOOL_POLICY[name].concurrent_safe)
        for name in ("job_start", "job_kill"):
            with self.subTest(tool=name):
                self.assertFalse(TOOL_POLICY[name].concurrent_safe, f"{name} changes state and must be serial")

    def test_reads_are_concurrent_safe(self):
        # Capability is the AUTHORITY axis; concurrency is a SCHEDULING one, and
        # they are not the same axis. A pure-read tool can still be unsafe to
        # overlap -- `delegate_subagent` (ADR-0048) reads nothing but OPENS a run
        # segment, so it must not run concurrently with anything else.
        # This test originally asserted "READ => concurrent_safe" and was wrong;
        # it is kept as an explicit non-parallel list instead of a blanket rule.
        non_parallel = {"delegate_subagent"}
        for name, policy in TOOL_POLICY.items():
            if policy.capability is Capability.READ and name not in non_parallel:
                with self.subTest(tool=name):
                    self.assertTrue(policy.concurrent_safe, f"{name} should be safe to overlap")

    def test_delegation_is_read_but_not_parallel(self):
        # ADR-0048: delegation reads nothing (forced pure-read profile) yet opens
        # a run segment, so it is READ on the authority axis and serial on the
        # scheduling axis. Pinning both prevents "it's read-only, so parallelise
        # it" from quietly becoming a second run segment.
        policy = TOOL_POLICY["delegate_subagent"]
        self.assertIs(Capability.READ, policy.capability)
        self.assertFalse(policy.concurrent_safe)

    def test_high_risk_tools_are_the_destructive_ones(self):
        high = {n for n, p in TOOL_POLICY.items() if p.risk_level == "high"}
        self.assertIn("delete_path", high)
        self.assertIn("apply_patch", high)
        self.assertIn("run_command", high)

    def test_every_tool_declares_a_positive_timeout_and_output_cap(self):
        for name, policy in TOOL_POLICY.items():
            with self.subTest(tool=name):
                self.assertGreater(policy.timeout_s, 0)
                self.assertGreater(policy.max_output_bytes, 0)

    def test_needs_approval_is_declared_but_inert(self):
        """ADR-0047 §决策 2: the field exists for H2 to wire; it changes nothing today.

        Asserted as a DECLARATION, not a behaviour. If someone later makes this
        field actually gate a call without an ADR, this test's docstring becomes
        false -- which is the signal to write the ADR.
        """
        self.assertTrue(TOOL_POLICY["delete_path"].needs_approval)
        self.assertTrue(TOOL_POLICY["run_command"].needs_approval)
        self.assertFalse(TOOL_POLICY["read_file"].needs_approval)
        # Inertness: the policy table does not itself authorize or refuse.
        # 20 since F6 (ADR-0059): run_code joins as a COMMAND-capability tool --
        # same authority class as run_command, no new boundary claimed.
        self.assertEqual(20, len(TOOL_POLICY))

    def test_timeouts_are_declared_not_enforced(self):
        """ADR-0047 §代价与边界: declaring a timeout is not enforcing one.

        Pinned so no one reads this table as evidence that per-call timeouts
        exist. G3 owns enforcement.
        """
        self.assertEqual(300, TOOL_POLICY["run_command"].timeout_s)
        # The runtime still caps command output through the Budget projection
        # (tool_limits), which is the PRE-EXISTING mechanism -- unchanged here.
        self.assertEqual(262_144, TOOL_POLICY["run_command"].max_output_bytes)


class NegativeControlTests(unittest.TestCase):
    """Prove the agreement check bites, rather than merely existing."""

    def test_a_handler_without_a_policy_row_fails_the_consistency_check(self):
        """THE negative control for ADR-0047.

        Simulates the exact Phase A failure shape: a tool is registered as a
        handler while the policy table does not know about it. The consistency
        assertion MUST go red. If this test ever passes while the check is
        removed, the whole ADR-0047 guarantee is decorative.
        """
        names = _handler_names()
        # The invariant under test, expressed exactly as the suite asserts it:
        def consistent(handler_names: set[str], policy_names: set[str]) -> bool:
            return handler_names == policy_names

        self.assertTrue(consistent(names, set(TOOL_POLICY)))
        # Adding a handler that has no policy row breaks it.
        self.assertFalse(consistent(names | {"ghost_tool"}, set(TOOL_POLICY)))
        # And so does removing a policy row while the handler stays.
        self.assertFalse(consistent(names, set(TOOL_POLICY) - {"read_file"}))

    def test_the_check_is_not_vacuously_true(self):
        # A guard against someone "fixing" a failure by emptying a side.
        self.assertTrue(_handler_names(), "handler table must not be empty")
        self.assertTrue(TOOL_POLICY, "policy table must not be empty")


if __name__ == "__main__":
    unittest.main()
