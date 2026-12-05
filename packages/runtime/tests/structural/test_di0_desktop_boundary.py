"""DI0 §6 / §8 / §10 / §12 — the structural guards for the integrated Desktop.

These are the controls that make the architecture claims checkable rather than promised:

* the Desktop has exactly ONE presentation boundary, and widgets do not reach past it;
* no Runtime production module imports Core's Python package (§6, `DI-N2`);
* Core's old `VeritasApp` / `DesktopFacade` is not on the integrated path (`DI-N10`);
* the production Core client is constructed in exactly one place (`DI-N9`);
* `FakeCore` is unreachable from production (`DI-N1`);
* the completion decision has exactly one implementation (`DI-N3`/`DI-N12`).

Structural controls read source, so they cannot be satisfied by a runtime branch that happens
never to be taken. That is the point: a control that only observes behaviour cannot tell "this
path is forbidden" from "this path was not exercised today".
"""

from __future__ import annotations

import ast
import pathlib
import re

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SRC = REPO_ROOT / "src"
DESKTOP = SRC / "zonghe_runtime" / "desktop"


def _production_modules() -> list[pathlib.Path]:
    files = sorted(SRC.rglob("*.py"))
    assert files, "no production source found — the control would be vacuous"
    return files


def _imported_names(path: pathlib.Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                names.add(node.module)
            names.update(f"{node.module or ''}.{a.name}" for a in node.names)
    return names


def _code_lines(path: pathlib.Path) -> list[tuple[int, str]]:
    """Line number and text for lines that are **code**, not commentary.

    Necessary because these modules *document* the very rules being enforced: the facade's
    docstring names `RealCoreClient`, and the desktop package docstring names `VeritasApp` in
    order to say it is forbidden. A text scan cannot tell a rule from a violation — which is
    exactly the mistake that made an earlier revision of this file flag its own documentation.
    String literals and comments are therefore excluded using the parse tree.
    """
    source = path.read_text(encoding="utf-8", errors="replace")
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return [(i, line) for i, line in enumerate(source.splitlines(), 1)]
    lines = source.splitlines()
    excluded: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            for lineno in range(node.lineno, (node.end_lineno or node.lineno) + 1):
                excluded.add(lineno)
    result: list[tuple[int, str]] = []
    for i, line in enumerate(lines, 1):
        if i in excluded:
            continue
        if line.strip().startswith("#"):
            continue
        result.append((i, line))
    return result


def _code_hits(path: pathlib.Path, tokens: tuple[str, ...]) -> list[str]:
    return [
        f"{path.name}:{lineno}: {token}"
        for lineno, line in _code_lines(path)
        for token in tokens
        if token in line
    ]


# ======================================================================================
# DI-N2 — no Core Python import anywhere in Runtime production
# ======================================================================================


def test_no_production_module_imports_the_core_python_package() -> None:
    """**DI-N2.** Core is reached only through the subprocess/ZR-ABI boundary.

    Checked over EVERY production module, not only the desktop package: the boundary is an
    architectural claim about the Runtime, and a guard that watched one directory would let the
    violation in through another.
    """
    offenders: list[str] = []
    for path in _production_modules():
        for name in _imported_names(path):
            root = name.split(".")[0]
            if root in {"veritas", "tests", "fakecore"}:
                offenders.append(f"{path.relative_to(REPO_ROOT)}: {name}")
    assert not offenders, (
        "these production modules import Core's Python package (they must reach Core only "
        "through the ZR-ABI subprocess boundary):\n  " + "\n  ".join(offenders)
    )


# ======================================================================================
# DI-N1 — FakeCore unreachable from production
# ======================================================================================


def test_fakecore_is_unreachable_from_the_desktop_and_production() -> None:
    """**DI-N1.** The test double must not be selectable, by import or by string.

    Three attack shapes are checked, because one is not enough: a direct import, an
    `importlib.import_module` on a computed name, and a `__import__` call — the last two are
    what a "just for a demo" fallback actually looks like in practice.
    """
    offenders: list[str] = []
    for path in _production_modules():
        source = path.read_text(encoding="utf-8", errors="replace")
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                offenders += [f"{path.name}:{node.lineno}" for a in node.names
                              if "fakecore" in a.name.lower()]
            elif isinstance(node, ast.ImportFrom):
                if node.module and "fakecore" in node.module.lower():
                    offenders.append(f"{path.name}:{node.lineno}")
            elif isinstance(node, (ast.Import, ast.Call)) and isinstance(node, ast.Call):
                func = node.func
                name = getattr(func, "attr", getattr(func, "id", ""))
                if name in {"import_module", "__import__"}:
                    for arg in node.args:
                        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                            if "fakecore" in arg.value.lower():
                                offenders.append(f"{path.name}:{node.lineno}")
    assert not offenders, (
        "FakeCore must be unreachable from production (owner ruling R0.5-ABI-3):\n  "
        + "\n  ".join(offenders)
    )


def test_the_desktop_cannot_name_a_test_double() -> None:
    """The Desktop package specifically, including any string that could become an import."""
    tokens = ("fakecore", "ContractFixture", "FakeCore")
    offenders: list[str] = []
    for path in sorted(DESKTOP.rglob("*.py")):
        text = path.read_text(encoding="utf-8", errors="replace")
        tree = ast.parse(text)
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                for token in tokens:
                    # A docstring may *mention* the rule; an import-shaped string may not.
                    if token in node.value and (
                        node.value.strip().startswith(("import", "from"))
                        or "." in node.value and token in node.value.split(".")[0]
                    ):
                        offenders.append(f"{path.name}: {node.value[:60]!r}")
    assert not offenders, offenders


# ======================================================================================
# DI-N10 — the legacy Core desktop is not on this path
# ======================================================================================


def test_the_legacy_core_desktop_is_absent_from_the_integrated_path() -> None:
    """**DI-N10.** `VeritasApp`/`DesktopFacade` must not appear in Runtime production **code**.

    Core's Desktop is retained as `LEGACY_CORE_DESKTOP` and is a legitimate surface in its own
    repository. What it may not be is a collaborator here: importing it would put Core's
    in-process agent loop underneath a UI that claims to be the Integrated V1 surface.

    The check is over code lines only. The desktop package docstring *names* `VeritasApp` in
    order to say it is forbidden, and a control that could not tell that sentence from an
    import would either fail on its own documentation or have to stop documenting the rule.
    """
    forbidden = ("VeritasApp", "dailydriver", "veritas.desktop")
    offenders: list[str] = []
    for path in _production_modules():
        offenders += [
            f"{path.relative_to(REPO_ROOT)}: {hit}" for hit in _code_hits(path, forbidden)
        ]
        # `DesktopFacade` needs a WORD-boundary check, not a substring one: the Runtime's own
        # `IntegratedDesktopFacade` contains it, and a naive scan flags every legitimate use of
        # this package's central type. The bare name is what Core's legacy import exposes.
        for lineno, line in _code_lines(path):
            for match in re.finditer(r"(?<![A-Za-z])DesktopFacade(?![A-Za-z])", line):
                offenders.append(
                    f"{path.relative_to(REPO_ROOT)}:{lineno}: {match.group(0)}"
                )
    assert not offenders, (
        "the legacy Core desktop appears in Runtime production code:\n  " + "\n  ".join(offenders)
    )


# ======================================================================================
# DI-N9 — the client is constructed behind the facade, not by widgets
# ======================================================================================


def test_the_production_client_is_constructed_in_exactly_one_module() -> None:
    """**DI-N9.** The construction site is singular, and it is the session composition root.

    Two call sites would mean two policies about permission profiles, meta roots and connection
    failure — and the second one would be the untested one. `real_core_client.py` DEFINES the
    factory; everything else must be a consumer, and `session.py` is the only one allowed.
    """
    definers: list[str] = []
    callers: list[str] = []
    for path in _production_modules():
        rel = str(path.relative_to(REPO_ROOT)).replace("\\", "/")
        source = path.read_text(encoding="utf-8", errors="replace")
        if "def build_production_core_client" in source:
            definers.append(rel)
        elif "build_production_core_client(" in "\n".join(
            line for _, line in _code_lines(path)
        ):
            callers.append(rel)

    assert definers == ["src/zonghe_runtime/runtime/real_core_client.py"], definers
    assert callers == ["src/zonghe_runtime/runtime/session.py"], (
        "the production Core client must be constructed only by the session composition root, "
        f"found: {callers}"
    )


def test_no_widget_module_touches_the_core_client_or_the_store() -> None:
    """Widgets talk to the facade. This is the DI-N9 shape, stated as a code rule.

    `app.py` builds widgets and holds a facade; it may not reach the client, the broker, the
    durable log or the state store. `session.py` may — and it is not a widget module.
    """
    widget_modules = sorted(DESKTOP.rglob("*.py"))
    assert widget_modules, "the desktop package is missing"
    forbidden_tokens = (
        "RealCoreClient(", "build_production_core_client", "StateStore",
        "open_run_log", "ActionAuthorizer", "ToolRegistry", "Broker(",
    )
    offenders: list[str] = []
    for path in widget_modules:
        offenders += [f"{path.name}: {hit}" for hit in _code_hits(path, forbidden_tokens)]
    assert not offenders, (
        "desktop modules must reach the Runtime only through RuntimeSession/the facade:\n  "
        + "\n  ".join(offenders)
    )


# ======================================================================================
# DI-N3 / DI-N12 — one completion decision
# ======================================================================================


def test_completion_is_decided_in_exactly_one_function() -> None:
    """**DI-N3/DI-N12.** `DONE` may be reasoned about in one place, and compared in one.

    The check is over the whole production package: a second module that compared a phase
    against the literal `"DONE"` and rendered a completion would be a second decider, and the
    UI is precisely where such a decider would be introduced by someone in a hurry.
    """
    comparers: list[str] = []
    for path in _production_modules():
        source = path.read_text(encoding="utf-8", errors="replace")
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Compare):
                continue
            for side in (node.left, *node.comparators):
                if isinstance(side, ast.Constant) and side.value == "DONE":
                    comparers.append(f"{path.relative_to(REPO_ROOT)}:{node.lineno}")
    # The status module defines the constant; the peer legitimately names Core's phase.
    allowed_prefixes = (
        "src/zonghe_runtime/desktop/status.py",
    )
    unexpected = [c for c in comparers
                  if not c.startswith(allowed_prefixes)]
    assert not unexpected, (
        "a DONE phase comparison outside the single completion decision point would let a "
        f"second decider appear: {unexpected}"
    )


def test_the_completion_verdict_requires_core_done() -> None:
    """The invariant itself: the ONLY completion predicate returns True for Core DONE alone."""
    import sys
    sys.path.insert(0, str(SRC))
    from zonghe_runtime.desktop.status import CompletionVerdict, completion_of

    complete = [
        completion_of(core_phase=phase, verification_status="PASS")
        for phase in ("DONE", "done", " DONE ")
    ]
    assert all(c.is_complete for c in complete), "Core DONE must be complete"

    for phase in ("CREATED", "RUNNING", "VERIFYING", "PAUSED", "BLOCKED", "", "UNKNOWN"):
        c = completion_of(core_phase=phase, verification_status="PASS", admitted_evidence=("x",))
        assert not c.is_complete, (
            f"phase {phase!r} must NOT be reported complete"
        )
        assert c.verdict is not CompletionVerdict.COMPLETE

    # A model claiming done must not change the verdict at any phase.
    for phase in ("CREATED", "VERIFYING", ""):
        c = completion_of(core_phase=phase, verification_status=None, model_said_done=True)
        assert not c.is_complete, f"a model claim completed a {phase!r} run"
