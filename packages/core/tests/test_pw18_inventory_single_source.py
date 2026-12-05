"""PW-1.8: the model-visible tool inventory is DERIVED, not hand-maintained.

Before this change ``context_compiler._TOOL_INVENTORY`` was a hand-written
tuple whose only guard was an equality test against ``TOOL_POLICY`` -- a new
tool needed someone to remember THREE places (policy row, ToolRuntime
definition, inventory tuple) and the failure mode of forgetting the third was
a red test, not a refused import. The single-source rule: the inventory is
computed from the same frozen tables every other surface derives from, so a
tool that reaches the model-visible Z0 block is the tool the policy declares,
by construction.

The model-facing words (read-only / mutating / executing / network) stay a
different register from the Capability enum -- the mapping between them is
itself a frozen constant, and the R16 truthfulness test now pins the MAPPING
instead of re-deriving per-tool expectations.
"""
from __future__ import annotations

import unittest

from veritas import context_compiler
from veritas.tool_catalog import TOOL_PARAMETERS
from veritas.tools import TOOL_CAPABILITY, TOOL_POLICY, ToolRuntime


class DerivedInventoryTests(unittest.TestCase):
    def test_inventory_is_derived_from_the_frozen_tables(self):
        derived = context_compiler.model_tool_inventory()
        self.assertEqual(dict(derived), {name: kind for name, kind in _derived_expectation()})

    def test_the_derived_tuple_is_stable_sorted_and_typed(self):
        derived = context_compiler.model_tool_inventory()
        names = [name for name, _ in derived]
        self.assertEqual(names, sorted(names), "deterministic order: sorted by tool name")
        self.assertEqual(len(derived), len(set(names)), "no duplicate entries")

    def test_a_new_policy_row_without_an_inventory_edit_still_shows_up(self):
        # The whole point of the single source: the inventory CANNOT forget a
        # tool. Simulate by checking the derivation inputs, since mutating the
        # frozen TOOL_POLICY at runtime would poison other tests.
        declared = {d.name for d in ToolRuntime._definitions}
        policy = set(TOOL_POLICY)
        params = set(TOOL_PARAMETERS)
        self.assertEqual(declared, policy, "definitions and policy agree (import-time guard)")
        self.assertEqual(params, policy, "parameters and policy agree (import-time guard)")
        # and the inventory is computed FROM that same set, not from a tuple:
        self.assertEqual({name for name, _ in context_compiler.model_tool_inventory()}, policy)

    def test_the_mapping_constant_is_the_frozen_register_bridge(self):
        mapping = context_compiler.CAPABILITY_MODEL_WORDS
        self.assertEqual(
            mapping,
            {
                "READ": "read-only",
                "WRITE": "mutating",
                "COMMAND": "executing",
                "NETWORK": "network",
            },
        )
        # every tool's derived kind goes through the mapping from ITS capability
        for name, kind in context_compiler.model_tool_inventory():
            with self.subTest(tool=name):
                self.assertEqual(kind, mapping[TOOL_CAPABILITY[name].name])

    def test_the_private_tuple_alias_stays_for_the_r16_pin(self):
        # The R16 test reads _TOOL_INVENTORY; it must keep seeing the derived
        # fact (not a stale copy), so the alias is the derived tuple itself.
        self.assertEqual(
            list(context_compiler._TOOL_INVENTORY),
            list(context_compiler.model_tool_inventory()),
        )


def _derived_expectation():
    from veritas.tools import TOOL_CAPABILITY

    mapping = context_compiler.CAPABILITY_MODEL_WORDS
    return sorted((name, mapping[capability.name]) for name, capability in TOOL_CAPABILITY.items())


if __name__ == "__main__":
    unittest.main()
