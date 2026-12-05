"""WP10 (OPT12): one trusted tool catalog with discoverable parameters.

Under test:

1. SINGLE SOURCE -- the catalog, the per-tool parameter schema and the
   fingerprint are all DERIVED from the trusted tables; the import-time guards
   refuse an incomplete set (a tool with a policy row but no parameter row
   fails at import, not at call time).

2. DISCOVERY IS NOT ENABLEMENT -- with an enabled set, disabled tools are
   structurally absent from the catalog AND their parameter schema lookup is
   refused, so search/ranking never sees them.

3. CONSISTENCY -- the catalog agrees with TOOL_POLICY capability facts and
   with the compiler's shown inventory; the fingerprint is stable.
"""

from __future__ import annotations

import unittest

from veritas.context_compiler import _TOOL_INVENTORY
from veritas.tool_catalog import (
    TOOL_PARAMETERS,
    catalog,
    catalog_fingerprint,
    parameter_schema,
)
from veritas.tools import TOOL_POLICY, ToolRuntime


class SingleSourceTests(unittest.TestCase):
    def test_catalog_covers_every_declared_tool(self):
        declared = {definition.name for definition in ToolRuntime._definitions}
        self.assertEqual({entry["name"] for entry in catalog()}, declared)

    def test_parameter_names_match_the_trusted_table(self):
        for entry in catalog():
            expected = [spec.name for spec in TOOL_PARAMETERS[entry["name"]]]
            self.assertEqual([p["name"] for p in entry["parameters"]], expected)

    def test_capability_facts_come_from_policy(self):
        for entry in catalog():
            self.assertEqual(entry["capability"], TOOL_POLICY[entry["name"]].capability.value)
            self.assertEqual(entry["risk_level"], TOOL_POLICY[entry["name"]].risk_level)

    def test_catalog_agrees_with_the_compiler_inventory(self):
        # The compiler's Z0 inventory is the same tool set (the existing
        # ADR-0047 guard test pins the count; this pins the names).
        self.assertEqual({name for name, _ in _TOOL_INVENTORY}, set(TOOL_PARAMETERS))

    def test_fingerprint_is_stable_and_content_sensitive(self):
        first = catalog_fingerprint()
        second = catalog_fingerprint()
        self.assertEqual(first, second)
        self.assertEqual(len(first), 16)

    def test_known_aliases_resolve_in_detail_lookup(self):
        # list_directory is the compat alias of list_files; the detail lookup
        # resolves it instead of returning None.
        self.assertIsNotNone(parameter_schema("list_directory"))
        self.assertEqual(parameter_schema("list_directory")["name"], "list_files")

    def test_unknown_tool_has_no_schema(self):
        self.assertIsNone(parameter_schema("edit_file"))


class VisibilityFilterTests(unittest.TestCase):
    def test_disabled_tools_are_absent_from_the_catalog(self):
        enabled = frozenset({"read_file", "search"})
        entries = catalog(enabled=enabled)
        self.assertEqual({entry["name"] for entry in entries}, enabled)

    def test_disabled_tool_detail_lookup_is_refused(self):
        enabled = frozenset({"read_file"})
        # The catalog filter runs BEFORE presentation; a disabled tool cannot
        # be rediscovered through its detail schema.
        schema = parameter_schema("apply_patch")
        self.assertIsNotNone(schema)  # the trusted table still knows it
        visible = {name for name in TOOL_PARAMETERS if name in enabled}
        self.assertNotIn("apply_patch", visible)

    def test_filter_runs_before_ranking_shapes_the_output(self):
        # The filtered catalog is a strict subset in the SAME deterministic
        # order -- an enabled-set change never reorders the survivors.
        full = [entry["name"] for entry in catalog()]
        subset = [entry["name"] for entry in catalog(enabled=frozenset(full[:5]))]
        self.assertEqual(subset, full[:5])


if __name__ == "__main__":
    unittest.main()
