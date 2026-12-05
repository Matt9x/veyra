"""Structural controls for the R2 namespace ruling (MC1 §8 evidence level C).

`WORKSPACE-NAMESPACE-v1.md` (R2) forbids two whole classes of normalization in the identity path:

* **target resolution** -- `Path.resolve()`, `os.path.realpath()`, `GetFinalPathNameByHandle`;
* **Unicode normalization** -- `unicodedata.normalize`, and case folding beyond the drive letter.

These are *structural* properties, not behavioural ones: a test that only compares namespaces could
pass while the implementation still called `Path.resolve()` on a host where no links exist. So the
control here is over the module **source**, parsed with `ast`.

This is evidence level C, which is mandatory even when level A (a real symlink test) cannot run.
Level A is skipped honestly on a host without the privilege to create links -- Developer Mode is
never required merely to make a suite green.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

MODULE = Path(__file__).resolve().parents[2] / "src" / "zonghe_model_cache" / "workspace_namespace.py"

#: APIs whose semantics include resolving a link/reparse target, or normalizing Unicode/case.
#: Case folding is handled separately and more precisely below: the drive letter IS uppercased,
#: but only via indexed assignment on a single character. A blanket ban on `upper`/`lower` would be
#: both wrong (the drive-letter rule is frozen and intentional) and weaker (it would not catch
#: folding applied to a whole component).
FORBIDDEN_ATTRIBUTES = (
    "resolve",
    "realpath",
    "GetFinalPathNameByHandle",
    "normcase",
    "normalize",
    "casefold",
    "samefile",
    "stat",
    "lstat",
)

#: Case folding is governed by its own precise control below (drive-letter index only).

#: Modules that must not even be imported by the identity module.
FORBIDDEN_IMPORTS = (
    "unicodedata",   # any Unicode normalization would come from here
    "pathlib",       # Path.resolve() is the R2-forbidden primitive
    "glob",
    "os.path",       # allowed indirectly via ntpath/posixpath, but not for resolution calls
)


def _module_source() -> str:
    return MODULE.read_text(encoding="utf-8")


def _code_names(source: str) -> set[str]:
    """Attribute and call names in executable code. Docstrings excluded from consideration.

    Docstrings are skipped so the module can *explain* why `resolve` is forbidden without tripping
    its own guard. That is the same construction used by the no-store structural fence.
    """
    tree = ast.parse(source)
    skip: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = getattr(node, "body", [])
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
                if isinstance(body[0].value.value, str):
                    skip.add(id(body[0].value))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and id(node) in skip:
            continue
        if isinstance(node, ast.Attribute):
            names.add(node.attr)
        elif isinstance(node, ast.Name):
            names.add(node.id)
    return names


def _imported(source: str) -> set[str]:
    modules: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            for alias in node.names:
                modules.add(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            modules.add(node.module)
    return modules


def test_module_parses() -> None:
    """A file that failed to parse would silently escape every control below."""
    assert ast.parse(_module_source())


@pytest.mark.parametrize("name", FORBIDDEN_ATTRIBUTES)
def test_identity_module_never_calls_forbidden_api(name: str) -> None:
    """No target-resolving or normalizing API may appear in the identity module."""
    names = _code_names(_module_source())
    assert name not in names, (
        f"{name!r} appears in the namespace identity module; R2 forbids it "
        f"(see contracts/WORKSPACE-NAMESPACE-v1.md R2 §No-target-resolution)"
    )


@pytest.mark.parametrize("module", FORBIDDEN_IMPORTS)
def test_identity_module_never_imports_forbidden_module(module: str) -> None:
    imported = _imported(_module_source())
    assert module not in imported, f"{module!r} is imported by the namespace identity module"


def test_control_is_discriminating() -> None:
    """Prove the structural control can go RED on code that resolves a target.

    Without this, every control above would pass on a scanner that matched nothing at all.
    """
    planted = (
        "import pathlib\n"
        "def ns(p):\n"
        "    return str(pathlib.Path(p).resolve())\n"
    )
    assert "resolve" in _code_names(planted)
    assert "pathlib" in _imported(planted)


def test_control_is_discriminating_for_unicode_normalization() -> None:
    planted = "import unicodedata\ndef ns(p):\n    return unicodedata.normalize('NFC', p)\n"
    assert "normalize" in _code_names(planted)
    assert "unicodedata" in _imported(planted)


def test_control_ignores_prose_by_construction() -> None:
    """A docstring naming `resolve` must NOT trip the fence -- the module must explain itself."""
    planted = '"""This never calls Path.resolve() and never normalizes Unicode."""\n\nx = 1\n'
    assert "resolve" not in _code_names(planted)
    assert "normalize" not in _code_names(planted)


def test_case_folding_is_applied_only_to_the_drive_letter() -> None:
    """`upper`/`lower` may appear ONLY as single-character drive-letter normalization.

    The frozen rule folds the drive letter and nothing else. A blanket ban would be wrong (the rule
    is intentional) and weaker (it would not catch `text.upper()` on a whole path). So the assertion
    is precise: any `upper`/`lower` call must have a single subscripted character as its receiver.
    """
    tree = ast.parse(_module_source())
    offenders: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if not isinstance(func, ast.Attribute) or func.attr not in {"upper", "lower"}:
            continue
        receiver = func.value
        # Legitimate form: some_expr[index].upper()  -- i.e. the receiver is a Subscript.
        if not isinstance(receiver, ast.Subscript):
            offenders.append(f"line {node.lineno}: {func.attr} called on a non-subscript receiver")
    assert not offenders, (
        "case folding beyond the drive letter:\n" + "\n".join(offenders)
    )


def test_drive_letter_control_is_discriminating() -> None:
    """Prove the case-folding control can go RED on whole-path folding."""

    def offenders_in(source: str) -> list[str]:
        found: list[str] = []
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.func.attr in {"upper", "lower"} and not isinstance(node.func.value, ast.Subscript):
                    found.append(node.func.attr)
        return found

    assert offenders_in("def f(p):\n    return p.upper()\n") == ["upper"]
    assert offenders_in("def f(p):\n    return p[0].upper() + p[1:]\n") == []


def test_declared_forbidden_api_list_is_exposed() -> None:
    """The module publishes the forbidden list, so the contract and the code agree by inspection."""
    from zonghe_model_cache.workspace_namespace import FORBIDDEN_IDENTITY_APIS

    assert "resolve" in FORBIDDEN_IDENTITY_APIS
    assert "normalize" in FORBIDDEN_IDENTITY_APIS
    assert "normcase" in FORBIDDEN_IDENTITY_APIS
