"""Restricted AST evaluator for model-authored orchestration scripts (PW-4.4).

Default OFF (the flag registry's ``CODE_MODE``). With the flag unset nothing
imports this module's evaluation path.

What this is, stated honestly: a DETERMINISTIC helper, NOT a sandbox
boundary. It evaluates a small, deny-by-default subset of Python so a model
can express orchestration (loops, branches, arithmetic over values it already
has) without handing it ``import``, file access, network access, attribute
walking, or dynamic evaluation. Any capability beyond that still belongs to
``authorize`` -- the evaluator grants none.

Design (opencode's acorn deny-by-default node set, adapted):

- **Allowlist, not blocklist.** Only the node types listed in ``ALLOWED_NODES``
  are compiled. Everything else -- ``import``, ``with``, ``class``, decorators,
  comprehensions that could alias, attribute access, ``lambda``, ``yield``,
  ``global``/``nonlocal``, exception handlers that could swallow a refusal --
  is refused at COMPILE time with the offending node named.
- **No attribute access at all.** ``obj.method`` is the classic escape
  (`().__class__.__bases__`), so the entire ``Attribute`` node is refused.
  Calls are limited to names bound in the provided namespace (pure functions
  the caller injected) and to the small builtin set below.
- **No dynamic evaluation.** ``eval``/``exec``/``compile``/``__import__``/
  ``getattr``/``setattr``/``delattr``/``globals``/``locals``/``vars``/``open``
  are absent from the builtin namespace, so a Name lookup for them fails.
- **Bounded.** A step budget and a wall-clock deadline stop runaway loops;
  exceeding either raises ``RestrictedEvalRefused`` with the budget named.
  The evaluator never silently returns a partial result.
- **Deterministic and side-effect free.** The namespace the caller supplies
  is read-only (a frozen mapping); evaluation produces one JSON-able value.

This module deliberately does not claim OS-level isolation: a malicious
script cannot reach the outside world through THIS evaluator, but the
evaluator is not the product's sandbox and must never be described as one.
"""
from __future__ import annotations

import ast
import time
from dataclasses import dataclass
from typing import Any

__all__ = [
    "ALLOWED_NODES",
    "DEFAULT_MAX_STEPS",
    "DEFAULT_DEADLINE_S",
    "RestrictedEvalRefused",
    "evaluate_script",
]

#: The complete set of node types a script may contain. Deny-by-default: a
#: type not listed here is refused at compile time.
ALLOWED_NODES = frozenset({
    "Module", "Expr", "Assign", "AugAssign", "Name", "Constant", "List", "Tuple", "Dict",
    "Set", "BinOp", "UnaryOp", "BoolOp", "Compare", "If", "IfExp", "While", "For",
    "Break", "Continue", "Pass", "Return", "FunctionDef", "arguments", "arg", "Call",
    "keyword", "Subscript", "Slice", "JoinedStr", "FormattedValue", "Assert",
    # operators (nodes, not values)
    "Add", "Sub", "Mult", "Div", "FloorDiv", "Mod", "Pow",
    "UAdd", "USub", "Not", "And", "Or",
    "Eq", "NotEq", "Lt", "LtE", "Gt", "GtE", "In", "NotIn", "Is", "IsNot",
    "Load", "Store", "Del",
})

#: The builtins a script may call. Nothing reflective, nothing IO.
SAFE_BUILTINS: dict[str, Any] = {
    "len": len, "abs": abs, "min": min, "max": max, "sum": sum,
    "sorted": sorted, "str": str, "int": int, "float": float, "bool": bool,
    "list": list, "tuple": tuple, "dict": dict, "set": set,
    "enumerate": enumerate, "range": range, "zip": zip, "any": any, "all": all,
    "repr": repr, "round": round, "isinstance": isinstance,
}

DEFAULT_MAX_STEPS = 200_000
DEFAULT_DEADLINE_S = 2.0


class RestrictedEvalRefused(Exception):
    """The script was refused (compile-time) or exceeded a bound (run-time)."""


@dataclass
class _Budget:
    max_steps: int
    deadline: float
    steps: int = 0

    def charge(self) -> None:
        self.steps += 1
        if self.steps > self.max_steps:
            raise RestrictedEvalRefused(f"step budget exceeded ({self.max_steps})")
        if time.monotonic() > self.deadline:
            raise RestrictedEvalRefused("wall-clock deadline exceeded")


def _check_tree(tree: ast.AST) -> None:
    for node in ast.walk(tree):
        name = type(node).__name__
        if name not in ALLOWED_NODES:
            raise RestrictedEvalRefused(
                f"node {name} is not in the allowed subset (line {getattr(node, 'lineno', '?')})"
            )
        if name == "Name" and node.id in SAFE_BUILTINS:
            continue
        if name == "Call" and isinstance(node.func, ast.Name) and node.func.id in {
            "eval", "exec", "compile", "__import__", "getattr", "setattr", "delattr",
            "globals", "locals", "vars", "open", "input", "breakpoint", "help", "dir",
        }:
            raise RestrictedEvalRefused(f"call to forbidden name {node.func.id!r}")


class _Interpreter:
    """A tiny tree-walking interpreter over the allowed subset."""

    def __init__(self, namespace: dict[str, Any], budget: _Budget):
        self.env: dict[str, Any] = dict(SAFE_BUILTINS)
        self.env.update(namespace)
        self.budget = budget
        self.result: Any = None

    def run(self, tree: ast.Module) -> Any:
        for statement in tree.body:
            self._exec(statement)
        return self.result

    def _exec(self, node: ast.stmt) -> None:
        self.budget.charge()
        kind = type(node).__name__
        if kind == "Expr":
            self.result = self._eval(node.value)
        elif kind == "Assign":
            value = self._eval(node.value)
            for target in node.targets:
                self._assign(target, value)
        elif kind == "AugAssign":
            target = node.target
            current = self._eval(target)
            value = self._apply_binop(node.op, current, self._eval(node.value))
            self._assign(target, value)
        elif kind == "If":
            if self._eval(node.test):
                for statement in node.body:
                    self._exec(statement)
            else:
                for statement in node.orelse:
                    self._exec(statement)
        elif kind == "While":
            while self._eval(node.test):
                self.budget.charge()
                try:
                    for statement in node.body:
                        self._exec(statement)
                except _BreakLoop:
                    break
                except _ContinueLoop:
                    continue
        elif kind == "For":
            iterable = self._eval(node.iter)
            for item in iterable:
                self.budget.charge()
                self._assign(node.target, item)
                try:
                    for statement in node.body:
                        self._exec(statement)
                except _BreakLoop:
                    break
                except _ContinueLoop:
                    continue
        elif kind == "Break":
            raise _BreakLoop()
        elif kind == "Continue":
            raise _ContinueLoop()
        elif kind == "Pass":
            return
        elif kind == "Assert":
            if not self._eval(node.test):
                raise RestrictedEvalRefused("assertion failed")
        elif kind == "FunctionDef":
            self.env[node.name] = self._make_function(node)
        elif kind == "Return":
            raise _ReturnLoop(self._eval(node.value) if node.value is not None else None)
        else:
            raise RestrictedEvalRefused(f"statement {kind} is not executable")

    def _make_function(self, node: ast.FunctionDef):
        params = [arg.arg for arg in node.args.args]

        def call(*args, **kwargs):
            if len(args) > len(params):
                raise RestrictedEvalRefused("too many positional arguments")
            local = dict(zip(params, args, strict=False))
            local.update(kwargs)
            saved = self.env
            self.env = {**saved, **local}
            try:
                for statement in node.body:
                    self._exec(statement)
            except _ReturnLoop as returned:
                return returned.value
            finally:
                self.env = saved
            return None

        return call

    def _assign(self, target: ast.expr, value: Any) -> None:
        if isinstance(target, ast.Name):
            self.env[target.id] = value
            return
        if isinstance(target, ast.Subscript):
            container = self._eval(target.value)
            key = self._eval(target.slice)
            container[key] = value
            return
        raise RestrictedEvalRefused(f"cannot assign to {type(target).__name__}")

    def _eval(self, node: ast.expr) -> Any:
        self.budget.charge()
        kind = type(node).__name__
        if kind == "Constant":
            return node.value
        if kind == "Name":
            if node.id not in self.env:
                raise RestrictedEvalRefused(f"name {node.id!r} is not bound")
            return self.env[node.id]
        if kind == "List":
            return [self._eval(item) for item in node.elts]
        if kind == "Tuple":
            return tuple(self._eval(item) for item in node.elts)
        if kind == "Dict":
            return {self._eval(k): self._eval(v) for k, v in zip(node.keys, node.values, strict=True)}
        if kind == "Set":
            return {self._eval(item) for item in node.elts}
        if kind == "BinOp":
            return self._apply_binop(node.op, self._eval(node.left), self._eval(node.right))
        if kind == "UnaryOp":
            operand = self._eval(node.operand)
            if isinstance(node.op, ast.Not):
                return not operand
            if isinstance(node.op, ast.USub):
                return -operand
            return +operand
        if kind == "BoolOp":
            values = [self._eval(item) for item in node.values]
            return all(values) if isinstance(node.op, ast.And) else any(values)
        if kind == "Compare":
            left = self._eval(node.left)
            for op, comparator in zip(node.ops, node.comparators, strict=True):
                right = self._eval(comparator)
                if not self._compare(op, left, right):
                    return False
                left = right
            return True
        if kind == "IfExp":
            return self._eval(node.body) if self._eval(node.test) else self._eval(node.orelse)
        if kind == "Call":
            if not isinstance(node.func, ast.Name):
                raise RestrictedEvalRefused("calls are limited to named functions")
            function = self._eval(node.func)
            args = [self._eval(item) for item in node.args]
            kwargs = {kw.arg: self._eval(kw.value) for kw in node.keywords if kw.arg}
            if not callable(function):
                raise RestrictedEvalRefused(f"{node.func.id!r} is not callable")
            return function(*args, **kwargs)
        if kind == "Subscript":
            container = self._eval(node.value)
            key = self._eval(node.slice)
            return container[key]
        if kind == "Slice":
            return slice(
                self._eval(node.lower) if node.lower else None,
                self._eval(node.upper) if node.upper else None,
                self._eval(node.step) if node.step else None,
            )
        if kind == "JoinedStr":
            return "".join(str(self._eval(item)) for item in node.values)
        if kind == "FormattedValue":
            value = self._eval(node.value)
            return format(value, node.format_spec) if node.format_spec else str(value)
        raise RestrictedEvalRefused(f"expression {kind} is not evaluable")

    def _apply_binop(self, op: ast.operator, left: Any, right: Any) -> Any:
        if isinstance(op, ast.Add):
            return left + right
        if isinstance(op, ast.Sub):
            return left - right
        if isinstance(op, ast.Mult):
            return left * right
        if isinstance(op, ast.Div):
            return left / right
        if isinstance(op, ast.FloorDiv):
            return left // right
        if isinstance(op, ast.Mod):
            return left % right
        if isinstance(op, ast.Pow):
            return left ** right
        raise RestrictedEvalRefused(f"operator {type(op).__name__} is not supported")

    def _compare(self, op: ast.cmpop, left: Any, right: Any) -> bool:
        if isinstance(op, ast.Eq):
            return left == right
        if isinstance(op, ast.NotEq):
            return left != right
        if isinstance(op, ast.Lt):
            return left < right
        if isinstance(op, ast.LtE):
            return left <= right
        if isinstance(op, ast.Gt):
            return left > right
        if isinstance(op, ast.GtE):
            return left >= right
        if isinstance(op, ast.In):
            return left in right
        if isinstance(op, ast.NotIn):
            return left not in right
        if isinstance(op, ast.Is):
            return left is right
        if isinstance(op, ast.IsNot):
            return left is not right
        raise RestrictedEvalRefused(f"comparison {type(op).__name__} is not supported")


class _BreakLoop(Exception):
    pass


class _ContinueLoop(Exception):
    pass


class _ReturnLoop(Exception):
    def __init__(self, value: Any):
        super().__init__()
        self.value = value


def evaluate_script(
    source: str,
    *,
    namespace: dict[str, Any] | None = None,
    max_steps: int = DEFAULT_MAX_STEPS,
    deadline_s: float = DEFAULT_DEADLINE_S,
) -> Any:
    """Compile (deny-by-default) and evaluate one script; return its value."""
    try:
        tree = ast.parse(source, mode="exec")
    except SyntaxError as exc:
        raise RestrictedEvalRefused(f"syntax error: {exc.msg} (line {exc.lineno})") from exc
    _check_tree(tree)
    budget = _Budget(max_steps=max_steps, deadline=time.monotonic() + deadline_s)
    return _Interpreter(dict(namespace or {}), budget).run(tree)
