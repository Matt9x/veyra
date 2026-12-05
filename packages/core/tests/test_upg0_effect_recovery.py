"""UPG0-B — effect classification comes from the trusted tool declaration, and UNKNOWN never replays.

Plan: §5.1 (one ToolDescriptor source), §5.2, §6.1 (UNKNOWN is not auto-replayed), §9 UPG0, §10.1 A10.

The defect this module was written against, reproduced before it was fixed. The preflight in
runner.py classified each call from a literal set::

    effect = "write" if name == "apply_patch" \
        else "command" if name in {"run_command", "run_tests"} \
        else "read"

That set knew three tools. Everything else -- delete_path, move_path, run_code, job_start, job_kill,
web_fetch, web_search -- fell through to "read", which resolves to PURE_READ whose recovery policy
is RETRY_SAFE. The effect classes that may be REPLAYED were therefore exactly the destructive ones,
and the safer answer was the one the code never gave.

The fix derives the class from ToolDefinition, the trusted declaration, in one place. These tests
assert the derivation, the closedness of the table (no non-read tool may be PURE_READ), and that an
unknown tool is graded UNKNOWN rather than read.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from veritas.settlement import (
    CommandIdempotency,
    EffectClass,
    RecoveryPolicy,
    classify_effect,
    policy_for,
)
from veritas.tools import ToolRuntime


def resolved(name):
    """The class and policy the product actually derives for one tool."""
    effect = classify_effect(
        ToolRuntime.declared_effect_class(name),
        command_idempotency=ToolRuntime.declared_idempotency(name),
    )
    return effect, policy_for(effect)


class TestNoNonReadToolIsClassedPureRead(unittest.TestCase):
    """§5.1: the class must come from the declaration, and the table must be closed."""

    def test_no_tool_that_is_not_declared_read_resolves_to_pure_read(self):
        offenders = [
            definition.name
            for definition in ToolRuntime._definitions
            if definition.effect_class != "read" and resolved(definition.name)[0] is EffectClass.PURE_READ
        ]
        self.assertEqual(
            offenders, [],
            "these tools declare a non-read effect but are still graded PURE_READ, whose recovery "
            "policy is RETRY_SAFE; got %r" % (offenders,),
        )

    def test_an_unknown_tool_is_graded_unknown_not_read(self):
        """The fall-through that produced the defect: unknown used to become `read`."""
        self.assertEqual(ToolRuntime.declared_effect_class("no-such-tool"), "unknown")
        effect, policy = resolved("no-such-tool")
        self.assertIs(effect, EffectClass.UNKNOWN)
        self.assertIs(policy, RecoveryPolicy.REQUIRE_HUMAN)


class TestDestructiveToolsAreNotRetrySafe(unittest.TestCase):
    """The concrete inversions the literal-set classifier produced."""

    def test_delete_and_move_are_reconcilable_writes_not_reads(self):
        for name in ("delete_path", "move_path"):
            with self.subTest(tool=name):
                effect, policy = resolved(name)
                self.assertIs(effect, EffectClass.RECONCILABLE_WRITE, name)
                self.assertIs(policy, RecoveryPolicy.RECONCILE_BY_HASH, name)

    def test_run_code_is_never_retry_safe(self):
        effect, policy = resolved("run_code")
        self.assertIsNot(effect, EffectClass.PURE_READ)
        self.assertIsNot(policy, RecoveryPolicy.RETRY_SAFE, "model-written code must not be auto-replayed")

    def test_job_start_and_kill_are_not_idempotent(self):
        for name in ("job_start", "job_kill"):
            with self.subTest(tool=name):
                effect, policy = resolved(name)
                self.assertIs(effect, EffectClass.NON_IDEMPOTENT_COMMAND, name)
                self.assertIs(policy, RecoveryPolicy.NO_AUTO_RETRY, name)

    def test_job_enumeration_is_idempotent_rather_than_unknown(self):
        """A read-only call must not escalate to a human as an UNKNOWN command."""
        for name in ("job_list", "job_output"):
            with self.subTest(tool=name):
                self.assertIs(resolved(name)[0], EffectClass.IDEMPOTENT_COMMAND, name)


class TestUnknownEffectsAreNeverReplayed(unittest.TestCase):
    """§6.1 / A10: an unproven effect is retained as UNKNOWN and never re-run."""

    def test_an_undeclared_command_is_unknown_and_requires_a_human(self):
        effect = classify_effect("command")
        self.assertIs(effect, EffectClass.UNKNOWN)
        self.assertIs(policy_for(effect), RecoveryPolicy.REQUIRE_HUMAN)

    def test_an_undeclared_tool_reports_undeclared_idempotency(self):
        """No tool may silently claim idempotency it was never granted."""
        self.assertIs(ToolRuntime.declared_idempotency("run_command"), CommandIdempotency.UNDECLARED)
        self.assertIs(ToolRuntime.declared_idempotency("no-such-tool"), CommandIdempotency.UNDECLARED)

    def test_recovery_does_not_retry_a_non_retry_safe_class(self):
        for effect in (EffectClass.UNKNOWN, EffectClass.NON_IDEMPOTENT_COMMAND):
            with self.subTest(effect=effect.value):
                self.assertIsNot(policy_for(effect), RecoveryPolicy.RETRY_SAFE)


class TestTheDeclarationDrivesTheAlias(unittest.TestCase):
    """An alias must resolve to the same declaration, not to a second one."""

    def test_a_compatibility_alias_resolves_to_its_target_declaration(self):
        self.assertEqual(
            ToolRuntime.declared_effect_class("list_directory"),
            ToolRuntime.declared_effect_class("list_files"),
        )
        self.assertEqual(
            ToolRuntime.declared_effect_class("search_files"),
            ToolRuntime.declared_effect_class("search"),
        )


if __name__ == "__main__":
    unittest.main()
