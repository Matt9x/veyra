"""UPG3 — the production registry and the manifest must not disagree.

This file exists because building the wiring found a **real drift**, not a hypothetical one:

  * the production registry (`workspace_tool_registrations()`) declared `run_command` as
    `IDEMPOTENT_COMMAND`, while the manifest declares it `UNKNOWN`; and
  * production declared `grep`/`list_dir`, which the manifest did not know about at all, while the
    manifest declared 17 tools production had never registered.

The first is the material one. `EffectClass.IDEMPOTENT_COMMAND` maps to
`RecoveryPolicy.RECONCILE_BY_PROBE` -- i.e. a crashed `run_command` may be probed and resumed --
whereas `UNKNOWN` maps to `REQUIRE_HUMAN`. Production was therefore granting *the weaker recovery*
to a command whose repeatability nobody had declared. That is the UPG0 defect (destructive tools
receiving `retry_safe`) reappearing one layer up, and it is exactly what §5.1 means by drift.

These tests assert the *agreement*, so re-introducing either half of the drift turns them red.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from zonghe_runtime.runtime.effect_class import EffectClass
from zonghe_runtime.runtime.tool_catalog import build_catalog
from zonghe_runtime.runtime.tool_contracts import ToolEffectClass
from zonghe_runtime.runtime.workspace_tool_family import workspace_tool_registrations


class TestProductionAndManifestAgree(unittest.TestCase):
    """§5.1: one manifest, or the safety classification is whoever was asked last."""

    def setUp(self):
        self.manifest = build_catalog()
        self.production = {r.tool_id: r for r in workspace_tool_registrations()}

    def test_every_production_tool_is_declared_in_the_manifest(self):
        """A registered tool the manifest has never seen is an unclassified tool."""
        undeclared = sorted(set(self.production) - set(self.manifest.tool_ids()))
        self.assertEqual(
            undeclared,
            [],
            f"these tools dispatch but are absent from the manifest: {undeclared}",
        )

    def test_no_production_tool_disagrees_with_the_manifest_on_effect_class(self):
        """The drift that matters: a weaker classification than the manifest declares."""
        disagreements = {
            tool_id: {
                "production": self.production[tool_id].effect_class.value,
                "manifest": self.manifest.get(tool_id).effect_class.value,
            }
            for tool_id in set(self.production) & set(self.manifest.tool_ids())
            if self.production[tool_id].effect_class.value
            != self.manifest.get(tool_id).effect_class.value
        }
        self.assertEqual(
            disagreements,
            {},
            f"the manifest and the production registry disagree: {disagreements}",
        )

    def test_run_command_matches_the_frozen_dd1_contract(self):
        """The specific finding, named so a regression has a readable failure.

        Building this catalog first declared `run_command` UNKNOWN, i.e. *stricter* than the DD1
        contract it was meant to mirror. A stricter independent table is still a second table, so
        this asserts agreement with the frozen declaration rather than a direction of strictness.
        """
        registration = self.production["run_command"]
        descriptor = self.manifest.get("run_command")

        self.assertIs(registration.effect_class, EffectClass.IDEMPOTENT_COMMAND)
        self.assertIs(descriptor.effect_class, ToolEffectClass.IDEMPOTENT_COMMAND)
        self.assertEqual(registration.effect_class.value, descriptor.effect_class.value)


if __name__ == "__main__":
    unittest.main()
