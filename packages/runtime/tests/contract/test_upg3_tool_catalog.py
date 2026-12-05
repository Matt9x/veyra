"""UPG3 — the tool catalog and the one manifest every surface derives from.

Plan §5.1 and §9 UPG3:

    "一份 manifest 生成模型 schema、Dispatcher 校验、Core 安全分类和 SDK；未知工具或参数返回
     可修复的结构化错误。"
    exit: "工具禁用/未配置真实不可调用；... 未配置则明确 unavailable"

The point of a single source is that the four derived surfaces cannot disagree. These tests
assert the DERIVATION (schema, validation and SDK all read the same descriptor), not just that
each surface exists -- a second copy of the tool list would pass the latter.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from zonghe_runtime.runtime.tool_catalog import CATALOG, build_catalog
from zonghe_runtime.runtime.tool_contracts import (
    ArgumentSpec,
    ManifestRefused,
    ToolArgumentError,
    ToolDescriptor,
    ToolEffectClass,
    ToolManifest,
    Visibility,
)

#: The plan's \u00a79 UPG3 list, plus the two ids the **frozen DD1 catalogue** already registers
#: (`list_dir`, `grep`). Building the dispatch wiring found that this manifest called those two
#: `list_files`/`search` -- a second vocabulary for tools that already existed under a tested
#: name. The DD1 ids are the contract, so they join the reviewed set; the manifest declares both
#: spellings because a caller written against either one must keep resolving.
REQUIRED = (
    "list_files", "list_dir", "grep", "read_file", "search", "list_tree",
    "apply_patch", "delete_path", "move_path",
    "run_command", "run_code", "run_tests",
    "git_status", "git_diff",
    "web_fetch", "web_search",
    "job_start", "job_kill", "job_list", "job_output",
    "skill", "delegate_subagent",
    "read_artifact",
    "read_repair_diagnostic",
    "update_plan",
)


class TestTheCatalogCoversTheRequiredFamilies(unittest.TestCase):
    """§9 UPG3 bullet 1 lists the behaviours the Native Runtime must reach."""

    def test_every_required_tool_is_declared(self):
        declared = set(build_catalog().tool_ids())
        missing = [tool for tool in REQUIRED if tool not in declared]
        self.assertEqual(missing, [], "the catalog does not declare %r" % (missing,))

    def test_the_catalog_declares_no_extra_tool(self):
        """A tool nobody listed is a tool nobody reviewed."""
        self.assertEqual(set(build_catalog().tool_ids()), set(REQUIRED))


class TestTheFourSurfacesAreDerivedFromOneDescriptor(unittest.TestCase):
    """The drift §5.1 names is between these surfaces, so the test binds them together."""

    def test_the_model_schema_matches_the_declared_arguments(self):
        manifest = build_catalog()
        schema = {entry["name"]: entry for entry in manifest.model_schema()}
        for tool_id in manifest.tool_ids():
            descriptor = manifest.get(tool_id)
            if descriptor.visibility is not Visibility.VISIBLE:
                self.assertNotIn(tool_id, schema, "a hidden tool must not be offered to the model")
                continue
            with self.subTest(tool=tool_id):
                properties = schema[tool_id]["parameters"]["properties"]
                self.assertEqual(set(properties), {spec.name for spec in descriptor.arguments})
                required = set(schema[tool_id]["parameters"]["required"])
                self.assertEqual(required, {spec.name for spec in descriptor.arguments if spec.required})

    def test_the_effect_class_is_derived_not_restated(self):
        manifest = build_catalog()
        for tool_id in manifest.tool_ids():
            with self.subTest(tool=tool_id):
                self.assertIs(manifest.effect_class_of(tool_id), manifest.get(tool_id).effect_class)

    def test_the_sdk_surface_defers_to_visibility(self):
        manifest = build_catalog()
        surface = manifest.sdk_surface()
        for tool_id in manifest.tool_ids():
            if manifest.get(tool_id).callable_now:
                self.assertIn(tool_id, surface)
            else:
                self.assertNotIn(tool_id, surface, "an unreachable tool must not appear in the SDK surface")

    def test_an_unknown_tool_is_graded_unknown_never_read(self):
        """The UPG0 finding, restated at the manifest boundary."""
        self.assertIs(build_catalog().effect_class_of("no-such-tool"), ToolEffectClass.UNKNOWN)


class TestAnUnconfiguredToolIsGenuinelyUnreachable(unittest.TestCase):
    """The exit condition: an unconfigured capability reads as unavailable, not present-and-empty."""

    def test_web_search_is_declared_unconfigured_with_a_reason(self):
        descriptor = build_catalog().get("web_search")
        self.assertFalse(descriptor.configured)
        self.assertTrue(descriptor.unavailable_reason, "an unavailable tool must say why")
        self.assertFalse(descriptor.callable_now)

    def test_dispatching_an_unconfigured_tool_is_refused_with_a_repairable_error(self):
        result = build_catalog().validate("web_search", {"query": "harness"})
        self.assertFalse(result.ok)
        self.assertEqual(result.error, ToolArgumentError.NOT_CONFIGURED)
        self.assertIn("search backend", result.detail)

    def test_a_disabled_tool_is_unreachable_and_reported_as_such(self):
        manifest = ToolManifest(
            [ToolDescriptor(tool_id="t", schema_version=1, effect_class=ToolEffectClass.PURE_READ,
                            arguments=(ArgumentSpec("a", "string", True),),
                            visibility=Visibility.DISABLED, concurrent_safe=True, resources=("fs:x",))]
        )
        self.assertFalse(manifest.get("t").callable_now)
        self.assertNotIn("t", manifest.sdk_surface())
        self.assertEqual(manifest.validate("t", {"a": "x"}).error, ToolArgumentError.NOT_ENABLED)


class TestValidationRefusalsAreStructuredAndRepairable(unittest.TestCase):

    def setUp(self):
        self.manifest = build_catalog()

    def test_an_unknown_tool_names_the_known_tools(self):
        result = self.manifest.validate("read_fil", {"path": "a"})
        self.assertEqual(result.error, ToolArgumentError.UNKNOWN_TOOL)
        self.assertIn("read_file", result.detail, "the refusal must help the caller repair the call")

    def test_a_missing_required_argument_names_it(self):
        result = self.manifest.validate("read_file", {})
        self.assertEqual(result.error, ToolArgumentError.MISSING_REQUIRED)
        self.assertEqual(result.argument, "path")

    def test_an_unexpected_argument_is_refused_rather_than_ignored(self):
        """Ignoring an unknown argument hides a caller typo behind a successful call."""
        result = self.manifest.validate("read_file", {"path": "a", "pth": "b"})
        self.assertEqual(result.error, ToolArgumentError.UNEXPECTED_ARGUMENT)
        self.assertEqual(result.argument, "pth")

    def test_a_wrong_type_is_refused(self):
        result = self.manifest.validate("read_file", {"path": "a", "max_lines": "many"})
        self.assertEqual(result.error, ToolArgumentError.WRONG_TYPE)
        self.assertEqual(result.argument, "max_lines")

    def test_a_boolean_is_not_an_integer(self):
        """bool is an int subclass; accepting it would let `true` silently mean 1."""
        manifest = ToolManifest(
            [ToolDescriptor(tool_id="t", schema_version=1, effect_class=ToolEffectClass.PURE_READ,
                            arguments=(ArgumentSpec("n", "integer", True),),
                            concurrent_safe=True, resources=("fs:x",))]
        )
        self.assertEqual(manifest.validate("t", {"n": True}).error, ToolArgumentError.WRONG_TYPE)

    def test_a_valid_call_is_accepted(self):
        self.assertTrue(self.manifest.validate("read_file", {"path": "README.md"}).ok)


class TestTheManifestRefusesAnInconsistentDeclaration(unittest.TestCase):
    """Cross-field rules are enforced at construction, so they cannot be forgotten at dispatch."""

    def test_a_non_read_tool_may_not_be_concurrent_safe(self):
        with self.assertRaises(ManifestRefused) as caught:
            ToolDescriptor(tool_id="w", schema_version=1, effect_class=ToolEffectClass.RECONCILABLE_WRITE,
                           concurrent_safe=True, resources=("fs:x",))
        self.assertIn("concurrent_safe", str(caught.exception))

    def test_an_unknown_effect_may_not_be_concurrent_safe(self):
        """UNKNOWN is a barrier: nobody has established that it is safe to overlap."""
        with self.assertRaises(ManifestRefused):
            ToolDescriptor(tool_id="u", schema_version=1, effect_class=ToolEffectClass.UNKNOWN,
                           concurrent_safe=True, resources=("net:x",))

    def test_a_concurrent_safe_tool_must_declare_its_resources(self):
        with self.assertRaises(ManifestRefused):
            ToolDescriptor(tool_id="r", schema_version=1, effect_class=ToolEffectClass.PURE_READ,
                           concurrent_safe=True, resources=())

    def test_duplicate_argument_names_are_refused(self):
        with self.assertRaises(ManifestRefused):
            ToolDescriptor(tool_id="d", schema_version=1, effect_class=ToolEffectClass.PURE_READ,
                           arguments=(ArgumentSpec("a", "string"), ArgumentSpec("a", "integer")))

    def test_an_unknown_argument_type_is_refused(self):
        with self.assertRaises(ManifestRefused):
            ToolDescriptor(tool_id="t", schema_version=1, effect_class=ToolEffectClass.PURE_READ,
                           arguments=(ArgumentSpec("a", "float"),))

    def test_reregistering_with_a_different_security_digest_is_refused(self):
        """A silent replacement would let a registration change a tool effect class."""
        manifest = ToolManifest(
            [ToolDescriptor(tool_id="t", schema_version=1, effect_class=ToolEffectClass.PURE_READ)]
        )
        with self.assertRaises(ManifestRefused):
            manifest.register(ToolDescriptor(tool_id="t", schema_version=1, effect_class=ToolEffectClass.UNKNOWN))

    def test_reregistering_an_identical_descriptor_is_a_no_op(self):
        descriptor = ToolDescriptor(tool_id="t", schema_version=1, effect_class=ToolEffectClass.PURE_READ)
        manifest = ToolManifest([descriptor])
        manifest.register(descriptor)
        self.assertEqual(manifest.tool_ids(), ("t",))

    def test_the_digest_ignores_a_description_change(self):
        """A description tweak must not invalidate an approval; an effect change must."""
        base = ToolDescriptor(tool_id="t", schema_version=1, effect_class=ToolEffectClass.PURE_READ,
                              arguments=(ArgumentSpec("a", "string", True, "old text"),))
        reworded = ToolDescriptor(tool_id="t", schema_version=1, effect_class=ToolEffectClass.PURE_READ,
                                  arguments=(ArgumentSpec("a", "string", True, "new text"),))
        self.assertEqual(base.digest(), reworded.digest())
        changed = ToolDescriptor(tool_id="t", schema_version=1, effect_class=ToolEffectClass.UNKNOWN,
                                 arguments=(ArgumentSpec("a", "string", True, "old text"),))
        self.assertNotEqual(base.digest(), changed.digest())


class TestTheCatalogAgreesWithCoresEffectVocabulary(unittest.TestCase):

    def test_every_declared_effect_class_is_a_core_spelling(self):
        for descriptor in CATALOG:
            with self.subTest(tool=descriptor.tool_id):
                self.assertIn(descriptor.effect_class.value,
                              {"PURE_READ", "RECONCILABLE_WRITE", "IDEMPOTENT_COMMAND",
                               "NON_IDEMPOTENT_COMMAND", "UNKNOWN"})

    def test_destructive_tools_are_never_pure_read(self):
        manifest = build_catalog()
        for tool_id in ("delete_path", "move_path", "run_code", "job_start", "job_kill"):
            with self.subTest(tool=tool_id):
                self.assertIsNot(manifest.effect_class_of(tool_id), ToolEffectClass.PURE_READ,
                                 "a destructive tool graded PURE_READ inherits the retry-safe policy")


if __name__ == "__main__":
    unittest.main()
