"""UPG3 wiring — the manifest is the registry’s only author.

The UPG3 execution report’s own §8 named this as the gap: tool_contracts/tool_catalog were
built and tested, but the Broker’s registry came from workspace_tool_registrations() -- a
**second** declaration. Two tables is the §5.1 defect one layer up, so these tests assert the
*derivation*, not the existence of either table.

Every test here fails if the wiring is replaced by a hand-written list of the same tools, which is
the point: "both tables agree today" is not the property being bought.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from zonghe_runtime.runtime.effect_class import EffectClass, PermissionClass
from zonghe_runtime.runtime.tool_catalog import build_catalog
from zonghe_runtime.runtime.tool_contracts import (
    ToolDescriptor,
    ToolEffectClass,
    ToolManifest,
    Visibility,
)
from zonghe_runtime.runtime.tool_wiring import (
    ManifestDrift,
    dispatch_surface,
    refuse_unknown_tool,
    registration_for,
    registry_from_manifest,
)
from zonghe_runtime.runtime.tools import UnknownTool


class TestTheRegistryIsDerivedFromTheManifest(unittest.TestCase):
    """The registered set is the manifest’s dispatchable set -- not a coincidentally equal list."""

    def test_every_callable_descriptor_is_registered(self):
        manifest = build_catalog()
        registry = registry_from_manifest(manifest)

        expected = {t for t in manifest.tool_ids() if manifest.get(t).callable_now}
        self.assertEqual(set(registry.declared_ids()), expected)

    def test_the_effect_class_comes_from_the_descriptor(self):
        manifest = build_catalog()
        registry = registry_from_manifest(manifest)

        for tool_id in registry.declared_ids():
            with self.subTest(tool=tool_id):
                self.assertEqual(
                    registry.get(tool_id).effect_class.value,
                    manifest.get(tool_id).effect_class.value,
                )

    def test_a_tool_the_manifest_does_not_declare_cannot_be_registered(self):
        """The structural half of §5.1: there is no path to a registration without a descriptor."""
        manifest = ToolManifest(())
        registry = registry_from_manifest(manifest)

        self.assertEqual(len(registry), 0)
        with self.assertRaises(UnknownTool):
            registry.get("delete_path")


class TestUnavailableToolsAreUnreachable(unittest.TestCase):
    """§9 UPG3 exit condition: disabled or unconfigured is *absent*, not *refused later*."""

    def test_an_unconfigured_tool_is_not_in_the_dispatch_registry(self):
        manifest = build_catalog()
        self.assertFalse(manifest.get("web_search").callable_now)

        registry = registry_from_manifest(manifest)

        self.assertNotIn("web_search", registry.declared_ids())
        with self.assertRaises(UnknownTool):
            registry.get("web_search")

    def test_a_disabled_tool_is_not_in_the_dispatch_registry(self):
        manifest = ToolManifest(
            (
                ToolDescriptor(
                    tool_id="t",
                    schema_version=1,
                    effect_class=ToolEffectClass.PURE_READ,
                    visibility=Visibility.HIDDEN,
                ),
            )
        )
        registry = registry_from_manifest(manifest)

        self.assertEqual(len(registry), 0)

    def test_the_inventory_view_is_opt_in_and_named(self):
        """The diagnostics surface needs to *report* an unavailable tool; taking it is explicit."""
        manifest = build_catalog()
        inventory = registry_from_manifest(manifest, include_unavailable=True)

        self.assertIn("web_search", inventory.declared_ids())
        self.assertGreater(len(inventory), len(registry_from_manifest(manifest)))


class TestTheDispatchSurfaceCannotDisagreeWithTheRegistry(unittest.TestCase):
    """Two functions deriving the same set must not be able to drift."""

    def test_the_reported_surface_equals_the_registered_set(self):
        manifest = build_catalog()

        self.assertEqual(
            dispatch_surface(manifest),
            registry_from_manifest(manifest).declared_ids(),
        )


class TestARepairableRefusal(unittest.TestCase):
    """§9 UPG3 bullet 2: an unknown tool returns an error a caller can act on."""

    def test_a_typo_is_distinguishable_from_a_switch_that_is_off(self):
        manifest = build_catalog()

        typo = refuse_unknown_tool(manifest, "read_fil")
        off = refuse_unknown_tool(manifest, "web_search")

        self.assertIn("unknown tool", typo)
        self.assertIn("read_file", typo)  # the near-miss is named, so the fix is obvious
        self.assertIn("not available", off)
        self.assertIn("no search backend", off)  # the *reason*, not just the state
        self.assertNotEqual(typo, off)

    def test_a_dispatchable_tool_has_no_refusal(self):
        self.assertEqual(refuse_unknown_tool(build_catalog(), "read_file"), "")


class TestPermissionGranularityIsDerivedNotDeclaredTwice(unittest.TestCase):
    """§5.2’s ASK split must follow the effect class, or it is the same drift in a second field."""

    def test_reads_are_read_and_everything_else_is_not(self):
        manifest = build_catalog()

        for tool_id in manifest.tool_ids():
            descriptor = manifest.get(tool_id)
            registration = registration_for(descriptor)
            with self.subTest(tool=tool_id):
                if descriptor.effect_class is ToolEffectClass.PURE_READ:
                    self.assertIs(registration.permission_class, PermissionClass.READ)
                else:
                    self.assertIsNot(
                        registration.permission_class,
                        PermissionClass.READ,
                        f"{tool_id} is {descriptor.effect_class.value} but graded READ",
                    )

    def test_a_destructive_tool_is_not_graded_as_a_read(self):
        """The UPG0 finding, asserted at the wiring layer: delete/move are not PURE_READ."""
        manifest = build_catalog()

        for tool_id in ("delete_path", "move_path", "run_code", "job_start", "job_kill"):
            with self.subTest(tool=tool_id):
                registration = registration_for(manifest.get(tool_id))
                self.assertIsNot(registration.effect_class, EffectClass.PURE_READ)
                self.assertIsNot(registration.permission_class, PermissionClass.READ)


class TestVocabularyDivergenceIsRefusedNotGuessed(unittest.TestCase):
    """A class with no Runtime equivalent must stop the build, not pick the nearer member."""

    def test_a_diverged_class_raises(self):
        import zonghe_runtime.runtime.tool_wiring as wiring

        descriptor = ToolDescriptor(
            tool_id="t", schema_version=1, effect_class=ToolEffectClass.PURE_READ
        )
        object.__setattr__(descriptor, "effect_class", "SOME_FUTURE_CLASS")

        with self.assertRaises(ManifestDrift):
            wiring._runtime_effect_class(descriptor)


if __name__ == "__main__":
    unittest.main()
