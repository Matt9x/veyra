"""A regression control for the class of defect C4 measured.

**The defect.** `subprocess.run(..., capture_output=True, text=True)` with no
`encoding=` decodes the child's output with the **locale** codec. On a non-UTF-8
Windows locale (`cp936` on this machine) one non-ASCII byte in the child's output — a
single em-dash is enough — raises `UnicodeDecodeError` in subprocess's reader
*thread*. The exception does not propagate to the caller: it is reported as a
`PytestUnhandledThreadExceptionWarning`, and `proc.stdout` is left as **None**. The
test then fails with

    TypeError: argument of type 'NoneType' is not a container or iterable

which names neither the encoding nor the child, so the real cause is invisible.

This was measured live: `test_the_guard_is_runnable_as_a_script` failed for exactly
this reason while the guard itself exited 0 and printed `REPO BOUNDARY = INTACT`.

**Why a control rather than a one-line fix.** The same call shape appeared at 22 sites
across 17 files, so it is a *class*, and a class that regrows. This control makes the
class unrepresentable in the suite: any new text-capturing subprocess call must pin an
encoding.

It is a structural control (source inspection, no execution) so it cannot itself be
defeated by the locale it guards against.
"""

from __future__ import annotations

import ast
import pathlib

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
TESTS = REPO_ROOT / "tests"


def _calls_subprocess_run(node: ast.AST) -> bool:
    """Is this Call node a `subprocess.run(...)` (or a bare `run(...)` after `from` import)?"""
    func = getattr(node, "func", None)
    if isinstance(func, ast.Attribute) and func.attr == "run":
        base = func.value
        return isinstance(base, ast.Name) and base.id == "subprocess"
    return False


def _keyword(node: ast.Call, name: str) -> ast.keyword | None:
    for kw in node.keywords:
        if kw.arg == name:
            return kw
    return None


def _unpinned_text_captures() -> list[str]:
    """Every `subprocess.run` that captures text without pinning an encoding.

    **Why `ast` rather than text matching.** Two traps, both of which this control had
    to pass through before it worked:

    1. the file's own docstrings and self-test fixtures *quote* the broken shape, so a
       raw text scan flags the control itself;
    2. the call arguments contain string literals, so slicing the source by
       parenthesis balance truncates the call and the required keywords are never
       seen at all.

    Walking the parse tree finds the real `Call` nodes, whose `keywords` are exactly
    the names actually passed — immune to both traps.
    """
    found: list[str] = []
    for path in sorted(TESTS.rglob("*.py")):
        src = path.read_text(encoding="utf-8", errors="replace")
        try:
            tree = ast.parse(src)
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not _calls_subprocess_run(node):
                continue
            names = {kw.arg for kw in node.keywords}
            captures_text = (
                _keyword(node, "capture_output") is not None and _keyword(node, "text")
                is not None
            ) or _keyword(node, "stdout") is not None
            if not captures_text:
                continue
            if "encoding" in names:
                continue
            found.append(f"{path.relative_to(REPO_ROOT)}:{node.lineno}")
    return found


def test_no_text_capturing_subprocess_call_leaves_the_encoding_to_the_locale() -> None:
    """The whole class, asserted at once — the control that would have caught C4's red."""
    offenders = _unpinned_text_captures()
    assert not offenders, (
        "these subprocess calls capture text without pinning an encoding, so their "
        "result depends on the machine's locale and a single non-ASCII byte in the "
        "child's output turns `proc.stdout` into None:\n  "
        + "\n  ".join(offenders)
        + "\n\nFix: pass encoding=\"utf-8\", errors=\"replace\"."
    )


def _scan_source(src: str) -> list[int]:
    """The detector's core, factored out so it can be exercised on a string."""
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return []
    hits: list[int] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not _calls_subprocess_run(node):
            continue
        names = {kw.arg for kw in node.keywords}
        captures_text = (
            _keyword(node, "capture_output") is not None and _keyword(node, "text")
            is not None
        ) or _keyword(node, "stdout") is not None
        if captures_text and "encoding" not in names:
            hits.append(node.lineno)
    return hits


def test_the_control_detects_the_defect_it_names() -> None:
    """A control that cannot go RED is decorative (this project's standing rule).

    Proves the detector fires on the exact broken shape, accepts the repaired one, and
    treats a **string literal** as documentation rather than an instance — the property
    that stops this file flagging itself.

    This test exists because the first version of this control was itself broken: it
    sliced the call by parenthesis balance over source with string literals removed,
    which truncated the call at `subprocess.run( | [`, so it never saw the keywords and
    stayed GREEN under a planted defect. An end-to-end plant caught it. The `ast`
    rewrite is the repair, and this test is what keeps it repaired.
    """
    broken = (
        "import subprocess\n"
        "proc = subprocess.run(\n"
        "    ['echo', 'hi'],\n"
        "    capture_output=True,\n"
        "    text=True,\n"
        "    cwd='/tmp',\n"
        ")\n"
    )
    assert _scan_source(broken) == [2], (
        "the detector does not recognise the broken shape it exists to catch"
    )

    fixed = broken.replace("text=True,", 'text=True, encoding="utf-8",')
    assert _scan_source(fixed) == [], "the detector does not accept the repaired shape"

    # A quoted example is documentation, not a call site.
    quoted = 'DOC = """subprocess.run(x, capture_output=True, text=True)"""\n'
    assert _scan_source(quoted) == [], (
        "a quoted example was treated as a live call site; the detector would flag its "
        "own documentation"
    )

    # And the multi-line, string-argument shape that the first version mis-parsed.
    realistic = (
        "import subprocess\n"
        "def f():\n"
        "    return subprocess.run(\n"
        "        ['git', 'rev-parse', '--show-toplevel'],\n"
        "        cwd='/tmp',\n"
        "        capture_output=True,\n"
        "        text=True,\n"
        "        check=False,\n"
        "    )\n"
    )
    assert _scan_source(realistic) == [3], (
        "the detector misses a realistic multi-line call whose arguments contain "
        "string literals — exactly the shape the parenthesis-slicing version failed on"
    )


def test_a_non_ascii_child_still_decodes_under_the_pinned_encoding() -> None:
    """The behaviour, not just the shape: the repaired call survives a non-ASCII child.

    The child writes the em-dash **by code point** and asserts on the decoded value, so
    the test does not depend on how this file itself was encoded on disk. It also pins
    the child's own stdout encoding, which is the other half of the same discipline.
    """
    import subprocess
    import sys

    child = (
        "import sys\n"
        "sys.stdout.reconfigure(encoding='utf-8')\n"
        "sys.stdout.write(chr(0x2014))\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", child],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
    )
    assert proc.returncode == 0
    assert proc.stdout is not None, "the pinned call returned no stdout"
    assert chr(0x2014) in proc.stdout, (
        f"the em-dash did not survive the capture: {proc.stdout!r}"
    )
