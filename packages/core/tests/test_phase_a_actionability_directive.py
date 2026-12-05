"""PHASE A -- the actionability directive must state the contract it refers to.

Why this exists
---------------
Measured on the committed real-model dogfood runs (`runtime/beta/g6-metrics/`):
`gated_reads_denied` was 35-58 per run while `declared_blocking_unknown_count` was
**0 in every single run**. The gate was refusing reads tens of times and the one
sanctioned way past it was never used.

The contract existed in three places (the packaged system prompt, the denial
message, the gate's own code) but NOT in the current-turn Z4 directive -- which is
what a model mid-exploration actually reads. The directive said "name the specific
unknown" without ever stating the token, or that undeclared reads stop being served.

These tests pin the two properties that were missing, and -- because
`context_compiler` cannot import `runner` (runner imports this module) -- they also
pin the restated literals to the runner's real constants so the restatement cannot
silently drift away from the rule it describes.
"""

from __future__ import annotations

import unittest

from veritas import context_compiler
from veritas.runner import (
    BLOCKING_UNKNOWN_PREFIX,
    READ_ONLY_HARD_GATE,
)


class MirroredConstantsCannotDriftTests(unittest.TestCase):
    """`context_compiler` restates two runner constants. Pin them to the source."""

    def test_the_hard_gate_mirror_equals_the_runner_constant(self):
        self.assertEqual(context_compiler._READ_ONLY_HARD_GATE_MIRROR, READ_ONLY_HARD_GATE)

    def test_the_blocking_unknown_prefix_mirror_equals_the_runner_constant(self):
        self.assertEqual(
            context_compiler._BLOCKING_UNKNOWN_PREFIX_MIRROR, BLOCKING_UNKNOWN_PREFIX
        )

    def test_this_module_still_does_not_import_the_runner(self):
        """The literals exist BECAUSE importing runner would be circular.

        If someone later 'simplifies' these into an import, that import is a cycle:
        `runner.py` imports `tool_schema_fingerprint` from this module.
        """
        import inspect

        source = inspect.getsource(context_compiler)
        self.assertNotIn("from .runner import", source)
        self.assertNotIn("import runner", source)


class DirectiveStatesTheContractTests(unittest.TestCase):
    """The two facts the model needs at the moment the gate applies."""

    def test_the_directive_names_the_exact_declaration_token(self):
        self.assertIn(BLOCKING_UNKNOWN_PREFIX, context_compiler._ACTIONABILITY_DIRECTIVE)

    def test_the_directive_says_declared_absence_has_a_consequence(self):
        directive = context_compiler._ACTIONABILITY_DIRECTIVE
        # the number the gate actually uses, not a rounded or approximate claim
        self.assertIn(str(READ_ONLY_HARD_GATE), directive)
        self.assertIn("stop being served", directive)

    def test_the_directive_keeps_its_original_three_options(self):
        """The fix must add information, not remove the guidance that was there."""
        directive = context_compiler._ACTIONABILITY_DIRECTIVE
        for expected in (
            "smallest justified edit",
            "specific unknown",
            "declare the task blocked",
            "Do not continue broad exploration",
        ):
            with self.subTest(fragment=expected):
                self.assertIn(expected, directive)


class DirectiveReachesTheModelTests(unittest.TestCase):
    """The directive is only useful if it is rendered when the gate is near.

    Asserted against the COMPILED TEXT, which is what the provider receives --
    not against the internal zone payload, so a refactor of the zone layout
    cannot make this test pass while the model stops seeing the directive.
    """

    def _compile_text(self, streak: int) -> str:
        from veritas.contracts import Criterion, TaskSpec
        from veritas.state import RunState

        spec = TaskSpec(
            task_id="t",
            repo_root=".",
            request="orient in an unfamiliar repository",
            success_conditions=[Criterion(criterion_id="C1", description="d", evidence_method="read_file")],
        )
        state = RunState(run_id="r", task_id="t")
        compiled = context_compiler.ContextCompiler().compile(
            spec,
            state,
            [],
            actionability={"read_only_streak": streak, "tools_since_last_progress": streak},
        )
        return compiled.text

    def test_below_the_threshold_the_directive_is_not_rendered(self):
        text = self._compile_text(context_compiler._ACTIONABILITY_THRESHOLD - 1)
        self.assertNotIn(context_compiler._ACTIONABILITY_DIRECTIVE, text)

    def test_at_the_threshold_the_model_is_given_the_token(self):
        text = self._compile_text(context_compiler._ACTIONABILITY_THRESHOLD)
        self.assertIn(context_compiler._ACTIONABILITY_DIRECTIVE, text)
        self.assertIn(BLOCKING_UNKNOWN_PREFIX, text)
        self.assertIn("stop being served", text)


if __name__ == "__main__":
    unittest.main()
