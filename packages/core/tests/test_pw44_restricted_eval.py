"""PW-4.4: the restricted AST evaluator (CODE_MODE, default OFF).

The evaluator is a deterministic helper, NOT a sandbox. These tests pin the
deny-by-default boundary -- every classic escape is refused at compile time
or by the namespace, and nothing IO-capable is reachable:

1. Flag ships OFF.
2. Allowlist: the ordinary orchestration subset runs (loops, branches,
   arithmetic, functions, f-strings, subscripts, comprehensions are NOT
   allowed -- they are not in the node set).
3. Refused at compile time: import, attribute access, lambda, class, with,
   yield, global/nonlocal, comprehensions, decorators.
4. Refused by the namespace: open/eval/exec/compile/__import__/getattr/...
   (a Name lookup for them fails; the SAFE_BUILTINS set does not contain them).
5. Bounded: a runaway loop hits the step budget; a slow loop hits the
   deadline; both raise rather than returning a partial value.
6. Side-effect free: the caller's namespace mapping is not mutated.
"""
from __future__ import annotations

import unittest

from veritas.campaign_flags import flag_by_name, resolve_flag
from veritas.restricted_eval import (
    ALLOWED_NODES,
    SAFE_BUILTINS,
    RestrictedEvalRefused,
    evaluate_script,
)


class FlagTests(unittest.TestCase):
    def test_code_mode_ships_off(self):
        spec = flag_by_name("CODE_MODE")
        self.assertFalse(spec.default)
        self.assertFalse(resolve_flag(spec, environ={}))
        self.assertTrue(resolve_flag(spec, environ={"VERITAS_FLAG_CODE_MODE": "1"}))


class AllowedSubsetTests(unittest.TestCase):
    def test_arithmetic_and_assignment(self):
        self.assertEqual(evaluate_script("x = 2 + 3 * 4\nx"), 14)

    def test_loops_and_branches(self):
        script = """
total = 0
for i in range(5):
    if i % 2 == 0:
        total = total + i
    else:
        total = total + 1
total
"""
        self.assertEqual(evaluate_script(script), 8)  # evens 0+2+4=6, odds 1+1=2

    def test_functions_and_fstrings(self):
        script = """
def greet(name):
    return f"hi {name}"
greet("world")
"""
        self.assertEqual(evaluate_script(script), "hi world")

    def test_injected_pure_function(self):
        self.assertEqual(evaluate_script("double(21)", namespace={"double": lambda n: n * 2}), 42)

    def test_subscript_and_dict(self):
        self.assertEqual(evaluate_script("d = {'a': [1, 2]}\nd['a'][1]"), 2)


class CompileTimeRefusalTests(unittest.TestCase):
    def _refused(self, source: str) -> str:
        with self.assertRaises(RestrictedEvalRefused) as caught:
            evaluate_script(source)
        return str(caught.exception)

    def test_import_is_refused(self):
        self.assertIn("Import", self._refused("import os"))

    def test_attribute_access_is_refused(self):
        message = self._refused("(1).__class__")
        self.assertIn("Attribute", message)

    def test_lambda_and_class_are_refused(self):
        self.assertIn("Lambda", self._refused("f = lambda: 1"))
        self.assertIn("ClassDef", self._refused("class C: pass"))

    def test_with_yield_global_are_refused(self):
        self.assertIn("With", self._refused("with x: pass"))
        self.assertIn("Yield", self._refused("def g():\n    yield 1"))
        self.assertIn("Global", self._refused("def g():\n    global x\n    x = 1"))

    def test_comprehensions_are_refused(self):
        self.assertIn("ListComp", self._refused("[x for x in range(3)]"))

    def test_syntax_error_is_a_typed_refusal(self):
        self.assertIn("syntax error", self._refused("def broken("))


class NamespaceRefusalTests(unittest.TestCase):
    def test_io_and_reflection_names_are_unbound(self):
        for name in ("open", "eval", "exec", "compile", "__import__", "getattr", "setattr",
                     "globals", "locals", "vars", "input", "breakpoint"):
            with self.subTest(name=name):
                with self.assertRaises(RestrictedEvalRefused):
                    evaluate_script(f"{name}('x')")

    def test_safe_builtins_are_exactly_the_declared_set(self):
        forbidden = {"open", "eval", "exec", "compile", "__import__", "getattr", "setattr",
                     "delattr", "globals", "locals", "vars", "input", "breakpoint", "dir", "help"}
        self.assertEqual(SAFE_BUILTINS.keys() & forbidden, set())
        self.assertIn("len", SAFE_BUILTINS)
        self.assertIn("range", SAFE_BUILTINS)

    def test_unbound_name_is_refused(self):
        with self.assertRaises(RestrictedEvalRefused):
            evaluate_script("secret_global")


class BoundTests(unittest.TestCase):
    def test_runaway_loop_hits_the_step_budget(self):
        with self.assertRaises(RestrictedEvalRefused) as caught:
            evaluate_script("while True:\n    pass", max_steps=1000)
        self.assertIn("step budget", str(caught.exception))

    def test_deadline_is_enforced(self):
        with self.assertRaises(RestrictedEvalRefused) as caught:
            evaluate_script("while True:\n    pass", max_steps=10_000_000, deadline_s=0.05)
        self.assertIn("deadline", str(caught.exception))


class SideEffectTests(unittest.TestCase):
    def test_the_callers_namespace_is_not_mutated(self):
        namespace = {"seed": [1, 2]}
        evaluate_script("seed", namespace=namespace)
        self.assertEqual(namespace, {"seed": [1, 2]})


if __name__ == "__main__":
    unittest.main()
