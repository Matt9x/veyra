"""PW-4.2: deferred tool details and schema shrink-to-summary (TOOL_SEARCH).

Contract:

1. Flag ships OFF; off is a PASSTHROUGH to the frozen catalog shape.
2. The >5KB rule is a single constant: a schema at or below the threshold is
   untouched (a small tool's wire bytes never move); above it the entry is
   deferred with a summary that names the parameter count and the lookup.
3. Deferral never hides a tool: the entry still carries name/capability/risk,
   and the lookup returns the SAME trusted declaration.
4. The lookup refuses unknown names (None), never an invented schema.
5. Visibility still filters first: a tool absent from the enabled set is
   absent from the detailed catalog and unknown to the lookup.
"""
from __future__ import annotations

import unittest

from veritas.campaign_flags import flag_by_name, resolve_flag
from veritas.tool_catalog import catalog, parameter_schema
from veritas.tool_details import (
    DEFER_THRESHOLD_BYTES,
    TOOL_INFO_NAME,
    catalog_with_details,
    tool_info_payload,
)


class FlagTests(unittest.TestCase):
    def test_tool_search_ships_off(self):
        spec = flag_by_name("TOOL_SEARCH")
        self.assertFalse(spec.default)
        self.assertFalse(resolve_flag(spec, environ={}))
        self.assertTrue(resolve_flag(spec, environ={"VERITAS_FLAG_TOOL_SEARCH": "1"}))


class CatalogDetailTests(unittest.TestCase):
    def test_flag_off_is_the_frozen_catalog_shape(self):
        self.assertEqual(catalog_with_details(enabled_flag=False), catalog())

    def test_small_schemas_are_untouched(self):
        detailed = catalog_with_details(enabled_flag=True)
        for entry in detailed:
            self.assertNotIn("deferred", entry, "today's schemas are all well under the threshold")
            self.assertNotIn("summary", entry)
        # and the bytes are identical to the frozen catalog
        self.assertEqual(detailed, catalog())

    def test_the_threshold_is_one_constant(self):
        self.assertEqual(DEFER_THRESHOLD_BYTES, 5 * 1024)

    def test_an_oversized_schema_is_deferred_with_an_honest_summary(self):
        # Simulate the >5KB case by shrinking the threshold for this assertion
        # only (the production constant is untouched).
        import veritas.tool_details as details

        original = details.DEFER_THRESHOLD_BYTES
        details.DEFER_THRESHOLD_BYTES = 300
        try:
            detailed = details.catalog_with_details(enabled_flag=True)
        finally:
            details.DEFER_THRESHOLD_BYTES = original
        deferred = [e for e in detailed if e.get("deferred")]
        self.assertTrue(deferred, "entries above the threshold must be deferred")
        entry = deferred[0]
        self.assertEqual(entry["parameters"], [])
        self.assertIn("parameters", entry["summary"])
        self.assertIn(TOOL_INFO_NAME, entry["summary"])
        self.assertIn("capability", entry, "deferral never hides what the tool is")
        self.assertIn("risk_level", entry)

    def test_lookup_returns_the_same_trusted_declaration(self):
        payload = tool_info_payload("read_file")
        self.assertIsNotNone(payload)
        self.assertEqual(payload["schema"], parameter_schema("read_file"))
        self.assertEqual(payload["policy"]["name"], "read_file")

    def test_lookup_refuses_unknown_names(self):
        self.assertIsNone(tool_info_payload("no_such_tool"))
        self.assertIsNone(tool_info_payload("rm_rf"))

    def test_disabled_tools_are_absent_from_the_detailed_catalog(self):
        enabled = {"read_file", "search"}
        detailed = catalog_with_details(enabled=enabled, enabled_flag=True)
        names = {entry["name"] for entry in detailed}
        self.assertEqual(names, enabled)


if __name__ == "__main__":
    unittest.main()
