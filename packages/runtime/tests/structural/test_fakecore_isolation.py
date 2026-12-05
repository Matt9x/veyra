"""The FakeCore isolation control (owner ruling `R0.5-ABI-3`).

    "Add a structural control proving production code cannot import it."

A comment saying "test-only" is not a control. This module walks the **AST of every
production `.py` file** and fails if any of them names `fakecore`, `tests`, or the fake's
symbols — at import, in a string, or via `importlib`.

Three attacks it covers that a simple `grep` would miss:

1. `from tests.fakecore import FakeCore` — caught as a direct import.
2. `importlib.import_module("tests." + "fakecore")` — caught by inspecting string constants.
3. `__import__("tests.fakecore")` — caught as a call to a dunder import.

It also asserts the packaging half: `tests` is not among the packaged modules, so even a
successful import in a dev checkout could not ship.
"""

from __future__ import annotations

import ast
import pathlib
import sys

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
PRODUCTION_SRC = REPO_ROOT / "src"

#: Tokens that must not appear in production source at all.
FORBIDDEN_IMPORT_TOKENS: tuple[str, ...] = ("fakecore", "tests.fakecore", "FakeCore", "ContractFixture")


def _production_files() -> list[pathlib.Path]:
    files = sorted(PRODUCTION_SRC.rglob("*.py"))
    assert files, "no production source found — the control would be vacuous"
    return files


def _iter_string_constants(tree: ast.AST) -> list[str]:
    out: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            out.append(node.value)
    return out


def _imported_module_names(tree: ast.AST) -> list[str]:
    """Every module name reachable via import / from-import, including dunder calls."""
    names: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.extend(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                names.append(node.module)
            names.extend(f"{node.module or ''}.{a.name}" for a in node.names)
        elif isinstance(node, ast.Call):
            func = node.func
            # __import__("...") or importlib.import_module("...")
            is_dunder_import = isinstance(func, ast.Name) and func.id == "__import__"
            is_importlib_call = (
                isinstance(func, ast.Attribute)
                and func.attr in ("import_module", "load_module")
            )
            if is_dunder_import or is_importlib_call:
                for arg in node.args:
                    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                        names.append(arg.value)
    return names


@pytest.mark.parametrize("path", _production_files(), ids=lambda p: p.name)
def test_production_source_does_not_import_the_fake(path: pathlib.Path) -> None:
    """The structural control. Walks the AST rather than grepping text."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))

    for module_name in _imported_module_names(tree):
        for token in FORBIDDEN_IMPORT_TOKENS:
            assert token not in module_name, (
                f"{path.relative_to(REPO_ROOT)} imports {module_name!r}, which reaches test "
                f"infrastructure (matched {token!r}). FakeCore must be unreachable from production."
            )


@pytest.mark.parametrize("path", _production_files(), ids=lambda p: p.name)
def test_production_source_does_not_even_name_the_fake(path: pathlib.Path) -> None:
    """A string mention is also a leak path (dynamic import, logging, a config key)."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for literal in _iter_string_constants(tree):
        for token in ("fakecore", "FakeCore"):
            assert token not in literal, (
                f"{path.relative_to(REPO_ROOT)} contains the literal {literal!r}; a production "
                f"module must not be able to name the test double even as a string."
            )


def test_fakecore_lives_under_tests() -> None:
    """The clause 'live only in Runtime test infrastructure' — checked, not assumed."""
    fake_pkg = REPO_ROOT / "tests" / "fakecore" / "__init__.py"
    assert fake_pkg.is_file()
    assert fake_pkg.is_relative_to(REPO_ROOT / "tests")


def test_fakecore_is_not_packaged() -> None:
    """The clause 'never be packaged as production fallback'.

    Read the packaging declaration and assert `tests` is absent from the shipped packages.
    """
    pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "packages = [" in pyproject
    # Extract the packages list literal.
    start = pyproject.index("packages = [")
    end = pyproject.index("]", start)
    packages_literal = pyproject[start:end]
    assert "tests" not in packages_literal, (
        "tests/ must not be a packaged module; a packaged FakeCore could ship as a fallback"
    )
    assert "zonghe_runtime" in packages_literal


def test_fakecore_declares_no_second_authority() -> None:
    """The clause 'never become a second authority'.

    Structural assertion: the fake's public API has no method that returns a completion state,
    and it defines no type carrying one. We check the *names it exposes*, since a method named
    `complete()` would be the failure mode.
    """
    sys.path.insert(0, str(REPO_ROOT / "tests"))
    try:
        import fakecore  # noqa: PLC0415

        public = {n for n in dir(fakecore.FakeCore) if not n.startswith("_")}
        for name in public:
            low = name.lower()
            assert not any(t in low for t in ("done", "complete", "finish_ok", "verdict_set")), (
                f"FakeCore.{name} looks like a completion authority; the double may only "
                f"return decisions, never produce a completed state"
            )
        # Positive: it exposes the hypercalls the signed surface has. **R9 C2-R0: five, not six** —
        # `record_event` is gone from ABI/0.3, and the fixture's own authorisation clause is
        # "implement the exact pinned ZR-ABI contract", so a test-only member claiming signed
        # membership would be the drift this file exists to catch.
        for required in ("open_run", "view", "propose_finish", "authorize_action", "lease"):
            assert required in public, f"FakeCore must implement {required}"
        assert "record_event" not in public, (
            "FakeCore still exposes the ABI/0.2 record_event; ABI/0.3 has five hypercalls and the "
            "double must implement the pinned contract, not a superseded one"
        )
    finally:
        sys.path.remove(str(REPO_ROOT / "tests"))
        sys.modules.pop("fakecore", None)
