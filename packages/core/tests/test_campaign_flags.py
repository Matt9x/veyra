"""PW-0.2: the campaign flag registry pins its own vocabulary.

These tests are the "consistency" guard the registry's docstring promises: the
default set is frozen here, so the day a consuming package flips a default or
invents a flag outside the table, the diff lands in this file first.
"""
import unittest

from veritas import campaign_flags as cf


class RegistryIntegrityTests(unittest.TestCase):
    def test_registry_names_and_env_vars_are_unique(self) -> None:
        names = [spec.name for spec in cf.REGISTRY]
        env_vars = [spec.env_var for spec in cf.REGISTRY]
        self.assertEqual(len(names), len(set(names)), "duplicate flag name")
        self.assertEqual(len(env_vars), len(set(env_vars)), "duplicate env_var")

    def test_env_vars_wear_the_prefix_their_kind_dictates(self) -> None:
        for spec in cf.REGISTRY:
            expected = cf.CAPABILITY_PREFIX if spec.kind is cf.FlagKind.CAPABILITY else cf.KILL_SWITCH_PREFIX
            self.assertTrue(spec.env_var.startswith(expected), spec.env_var)
            self.assertEqual(spec.env_var, expected + spec.name)

    def test_capability_flags_default_off(self) -> None:
        for spec in cf.REGISTRY:
            if spec.kind is cf.FlagKind.CAPABILITY:
                self.assertIs(spec.default, False, f"{spec.name} must default OFF")

    def test_default_on_entries_are_kill_switches_only(self) -> None:
        default_on = [spec.name for spec in cf.REGISTRY if spec.default]
        self.assertEqual(default_on, ["ARTIFACT_READBACK"])

    def test_every_flag_has_purpose_and_owner(self) -> None:
        for spec in cf.REGISTRY:
            self.assertTrue(spec.purpose.strip(), spec.name)
            self.assertTrue(spec.owner_package.strip(), spec.name)


class ResolutionTests(unittest.TestCase):
    def test_absent_env_leaves_defaults(self) -> None:
        resolved = cf.resolve_all(environ={})
        for spec in cf.REGISTRY:
            self.assertIs(resolved[spec.name], spec.default)

    def test_capability_turns_on_with_truthy_tokens_only(self) -> None:
        spec = cf.flag_by_name("COMPACTION_LLM")
        for token in ("1", "true", "yes", "on", "TRUE", " On "):
            self.assertIs(cf.resolve_flag(spec, {"VERITAS_FLAG_COMPACTION_LLM": token}), True, token)
        for token in ("", "0", "false", "off", "maybe", " "):
            self.assertIs(cf.resolve_flag(spec, {"VERITAS_FLAG_COMPACTION_LLM": token}), False, token)

    def test_kill_switch_explicit_falsy_value_disables(self) -> None:
        spec = cf.flag_by_name("ARTIFACT_READBACK")
        self.assertIs(cf.resolve_flag(spec, {"VERITAS_SWITCH_ARTIFACT_READBACK": "0"}), False)
        self.assertIs(cf.resolve_flag(spec, {"VERITAS_SWITCH_ARTIFACT_READBACK": "1"}), True)
        self.assertIs(cf.resolve_flag(spec, {}), True)

    def test_snapshot_is_env_var_keyed_and_matches_resolve_all(self) -> None:
        env = {"VERITAS_FLAG_AGENTS_MD": "1", "VERITAS_SWITCH_TOOL_ENFORCE": "1"}
        snapshot = cf.resolved_snapshot(env)
        self.assertEqual(list(snapshot), [spec.env_var for spec in cf.REGISTRY])
        by_name = cf.resolve_all(env)
        for spec in cf.REGISTRY:
            self.assertIs(snapshot[spec.env_var], by_name[spec.name])
        self.assertIs(snapshot["VERITAS_FLAG_AGENTS_MD"], True)
        self.assertIs(snapshot["VERITAS_SWITCH_TOOL_ENFORCE"], True)

    def test_unknown_campaign_env_detects_typos_and_ignores_registered(self) -> None:
        env = {
            "VERITAS_FLAG_COMPACTION_LLM": "1",  # registered
            "VERITAS_FLAG_COMPACTION": "1",  # typo: missing suffix
            "VERITAS_SWITCH_TOOL_ENFORse": "1",  # typo
            "OTHER_FLAG": "1",  # no campaign prefix
        }
        self.assertEqual(cf.unknown_campaign_env(env), ("VERITAS_FLAG_COMPACTION", "VERITAS_SWITCH_TOOL_ENFORse"))

    def test_registry_lookup_misses_raise_key_error(self) -> None:
        with self.assertRaises(KeyError):
            cf.flag_by_name("DOES_NOT_EXIST")
        with self.assertRaises(KeyError):
            cf.flag_by_env_var("VERITAS_FLAG_DOES_NOT_EXIST")


class SpecConstructionTests(unittest.TestCase):
    def test_capability_flag_cannot_default_on(self) -> None:
        with self.assertRaises(ValueError):
            cf.FlagSpec(
                name="BAD",
                env_var="VERITAS_FLAG_BAD",
                kind=cf.FlagKind.CAPABILITY,
                default=True,
                purpose="x",
                owner_package="x",
            )

    def test_env_var_must_match_canonical_name(self) -> None:
        with self.assertRaises(ValueError):
            cf.FlagSpec(
                name="MISMATCH",
                env_var="VERITAS_FLAG_OTHER",
                kind=cf.FlagKind.CAPABILITY,
                default=False,
                purpose="x",
                owner_package="x",
            )

    def test_kill_switch_env_var_requires_switch_prefix(self) -> None:
        with self.assertRaises(ValueError):
            cf.FlagSpec(
                name="BAD",
                env_var="VERITAS_FLAG_BAD",
                kind=cf.FlagKind.KILL_SWITCH,
                default=False,
                purpose="x",
                owner_package="x",
            )


if __name__ == "__main__":
    unittest.main()
