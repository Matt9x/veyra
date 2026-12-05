"""R1.6 §8 — the structural control: `ExecutionLog → finish references` is IMPOSSIBLE.

The owner's §8:

    "`_propose_finish` must NOT iterate `ExecutionLog` to discover criterion/evidence
     references. Add a structural control proving this. `ExecutionLog → finish evidence refs`
     must be structurally impossible."

`§9` adds:

    "`ExecutionLog` may still contain Core event IDs, receipt IDs, criterion/evidence IDs for
     debugging/audit/replay diagnostics, but those copies are **annotations**. Deleting or
     corrupting them cannot change Core authority, Core evidence, Core finish verdict. **That
     distinction must become executable.**"

**Why this file is AST-based rather than behavioural.** A behavioural control — run the loop,
delete the log, compare verdicts — already exists in `test_r16_defect_a_log_coupling.py`, and it is
the *stronger* control in one sense because it exercises the real path. But it can only catch a
reintroduced coupling if the specific fixture happens to route a reference through it. A future
edit could re-introduce the read on a path that a scripted fixture never takes, and the behavioural
control would stay green. This control is the complement: it reads the production source and refuses
the *shape* wherever it appears, on any path.

**What is forbidden.** In the production package, a function that builds a finish reference must not
read an `ExecutionLog`. Concretely, this control fails if any module in `zonghe_runtime.runtime`
does any of:

  1. declares a parameter annotated `ExecutionLog` in a function whose name or body mentions
     `criterion_evidence_refs` / `finish_refs` / `propose_finish`;
  2. constructs a `(str, str)`-shaped pair by indexing into a log entry;
  3. passes an `ExecutionLog` (or an iteration over one) into `propose_finish`;
  4. iterates a name that is an `ExecutionLog` within 20 lines of a `crit`/`evidence` identifier
     use that feeds a call to `propose_finish`.

The check is deliberately blunt, in the same spirit as `FORBIDDEN_FIELD_TOKENS`: a false positive
costs a rename or a comment; a false negative is a second source of truth for completion evidence.

**What is allowed** (§9, made executable). `ExecutionLog` may still *carry* criterion and evidence
identifiers for diagnostics. `loop._record` writes `core_event_id=f"{criterion_id}:{evidence_id}"`
onto the log and *that is fine* — the log is an annotation store. The distinction this control
enforces is between **writing an id to the log** (permitted, diagnostic) and **reading a reference
out of the log to place on a completion proposal** (forbidden). §9 asks for exactly that line to be
executable, so it is drawn by call direction: a reference may flow *into* the log, never *out of* it
into `propose_finish`.
"""

from __future__ import annotations

import ast
import pathlib

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
RUNTIME_PKG = REPO_ROOT / "src" / "zonghe_runtime" / "runtime"

#: Names that mark a function as being on the completion-proposal path.
FINISH_PATH_TOKENS: tuple[str, ...] = (
    "criterion_evidence_refs",
    "finish_refs",
    "propose_finish",
)

#: The type whose reads must not reach the finish path.
LOG_TYPE_NAME = "ExecutionLog"

#: Parameter names that denote a log in this codebase. Used to catch a log reaching `propose_finish`
#: through an alias rather than through its annotation.
LOG_PARAM_NAMES: tuple[str, ...] = ("log", "execution_log", "attempt_log")

#: **Frontier close (2026-09-29), D2 attached-loop: one reviewed carve-out to Rule 1.**
#: `RuntimeLoop._run` — the shared body behind `run()` and the new `run_opened()` — legitimately
#: receives the owning session's already-opened log as `opened_log`, and it sits on the finish path
#: because it orchestrates the whole loop. A log *parameter on the orchestrator* is not a log *read
#: feeding finish references*: the finish proposal's references still come from the Core-origin
#: projection (`test_the_finish_proposal_is_built_from_a_core_origin_projection`), Rules 2-4 below
#: still forbid any log iteration, subscript or argument from reaching `propose_finish`, and the
#: behavioural control `test_r16_defect_a_log_coupling` still fails the run on log/verdict coupling.
#: The carve-out is pinned to the exact (function, parameter) pair, so a rename or a second use
#: re-fires this control instead of inheriting the allowance.
ATTACHED_LOOP_LOG_PARAMS: frozenset[tuple[str, str]] = frozenset({("_run", "opened_log")})


def _iter_modules():
    for path in sorted(RUNTIME_PKG.rglob("*.py")):
        yield path, ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def _annotation_name(node: ast.AST | None) -> str:
    if node is None:
        return ""
    return ast.unparse(node)


def _executable_tokens(node: ast.AST) -> str:
    """The names, attributes and string constants a function can actually *execute*.

    **Why this is not `ast.unparse(node)`.** The first version of this helper unparsed the whole
    function and substring-matched the finish-path tokens against the result — and `unparse` includes
    the source's comments. Measured at R9 C2-R0: `RuntimeLoop._record` was flagged as being on the
    finish path because a *comment* inside it explains that "Core resolves a locator on
    `propose_finish`", while the method's actual code never touches a completion proposal. That is the
    same defect class this whole file exists to catch, one level up: prose describing a defect is not
    the defect, and a scan that cannot tell them apart gets switched off the first time it cries wolf.

    So the surface is the AST's executable parts: identifiers, attribute names, and string literals
    (a literal can be a `getattr` argument, which is executable). Docstrings are excluded because they
    are documentation, exactly like comments.
    """
    pieces: list[str] = []
    body = list(getattr(node, "body", []))
    if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) \
            and isinstance(body[0].value.value, str):
        body = body[1:]  # the docstring, which is prose
    for sub in [*body, *getattr(node, "decorator_list", [])]:
        for inner in ast.walk(sub):
            if isinstance(inner, ast.Name):
                pieces.append(inner.id)
            elif isinstance(inner, ast.Attribute):
                pieces.append(inner.attr)
            elif isinstance(inner, ast.Constant) and isinstance(inner.value, str):
                pieces.append(inner.value)
            elif isinstance(inner, ast.arg):
                pieces.append(inner.arg)
    return " ".join(pieces)


def _funcs_missing_log_param(tree: ast.Module, path: pathlib.Path) -> list[str]:
    """Rule 1 — no function on the finish path may declare an `ExecutionLog` parameter."""
    findings: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        src = (node.name + " " + _executable_tokens(node)).lower()
        on_finish_path = any(tok.lower() in src for tok in FINISH_PATH_TOKENS)
        if not on_finish_path:
            continue
        for arg in [*node.args.args, *node.args.kwonlyargs]:
            ann = _annotation_name(arg.annotation)
            if LOG_TYPE_NAME in ann:
                if (node.name, arg.arg) in ATTACHED_LOOP_LOG_PARAMS:
                    continue
                findings.append(
                    f"{path.name}:{node.lineno} {node.name}() is on the finish path AND takes "
                    f"a parameter annotated {ann!r}"
                )
    return findings


def _log_iterated_into_finish(tree: ast.Module, path: pathlib.Path) -> list[str]:
    """Rules 2-4 — no `for ... in log` / log indexing may feed `propose_finish`."""
    findings: list[str] = []

    # Collect the names bound to an ExecutionLog in this module's signatures, so an alias is
    # caught too.
    log_names: set[str] = set(LOG_PARAM_NAMES)
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for arg in [*node.args.args, *node.args.kwonlyargs]:
                if LOG_TYPE_NAME in _annotation_name(arg.annotation):
                    log_names.add(arg.arg)

    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        src = ast.unparse(node)
        if "propose_finish" not in src:
            continue

        # Any `for X in <log>` inside a function that touches propose_finish.
        for sub in ast.walk(node):
            if isinstance(sub, (ast.For, ast.AsyncFor)):
                iter_src = ast.unparse(sub.iter)
                head = iter_src.split("[")[0].split(".")[0].strip()
                if head in log_names:
                    findings.append(
                        f"{path.name}:{sub.lineno} {node.name}() iterates {iter_src!r} and "
                        f"also touches propose_finish"
                    )
            # Any subscript of a log name, e.g. `log[0]` / `log.entries[i]`.
            if isinstance(sub, ast.Subscript):
                value_src = ast.unparse(sub.value)
                head = value_src.split("[")[0].split(".")[0].strip()
                if head in log_names:
                    findings.append(
                        f"{path.name}:{sub.lineno} {node.name}() subscripts {value_src!r} and "
                        f"also touches propose_finish"
                    )
    return findings


def _log_passed_to_propose_finish(tree: ast.Module, path: pathlib.Path) -> list[str]:
    """A log name must not be passed as an argument to a `propose_finish` call."""
    findings: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        callee = ast.unparse(node.func)
        if "propose_finish" not in callee:
            continue
        for kw in node.keywords:
            if kw.arg in LOG_PARAM_NAMES:
                findings.append(
                    f"{path.name}:{node.lineno} propose_finish called with {kw.arg}= (a log)"
                )
        for arg in node.args:
            arg_src = ast.unparse(arg)
            head = arg_src.split("[")[0].split(".")[0].strip()
            if head in LOG_PARAM_NAMES:
                findings.append(
                    f"{path.name}:{node.lineno} propose_finish called with log argument "
                    f"{arg_src!r}"
                )
    return findings


def collect_findings() -> list[str]:
    findings: list[str] = []
    for path, tree in _iter_modules():
        findings += _funcs_missing_log_param(tree, path)
        findings += _log_iterated_into_finish(tree, path)
        findings += _log_passed_to_propose_finish(tree, path)
    return findings


# ======================================================================================
# The control
# ======================================================================================


def test_execution_log_cannot_reach_the_finish_reference_path() -> None:
    """§8 — the production source contains no `ExecutionLog → finish refs` path."""
    findings = collect_findings()
    assert not findings, (
        "an ExecutionLog read can reach the finish-reference path. §8 requires this to be "
        "structurally impossible, not merely currently-unused:\n  " + "\n  ".join(findings)
    )


def test_the_finish_proposal_is_built_from_a_core_origin_projection() -> None:
    """Positive counterpart: the refs actually come from the Core-origin type.

    A negative control alone would pass on a module that had simply been emptied. This asserts the
    replacement is present and wired.
    """
    loop_src = (RUNTIME_PKG / "loop.py").read_text(encoding="utf-8")
    assert "CoreOriginRefProjection" in loop_src, "the Core-origin projection is not wired in"
    assert "refs.finish_refs()" in loop_src, "the finish proposal does not read the projection"


def test_the_control_can_go_red() -> None:
    """§20 — prove the sabotage reaches the seam.

    Build a module that *does* couple the log to finish refs, and require the checker to flag it.
    A control that cannot go red is itself a defect, so this is asserted rather than assumed.
    """
    offending = ast.parse(
        "from .log import ExecutionLog\n"
        "def _propose_finish(*, log: ExecutionLog, refs):\n"
        "    pairs = tuple(\n"
        "        (e.entry.core_event_id.split(':')[0], e.entry.core_event_id.split(':')[1])\n"
        "        for e in log\n"
        "    )\n"
        "    return self.core.propose_finish(\n"
        "        ProposeFinishRequest(criterion_evidence_refs=pairs), authority_epoch=0\n"
        "    )\n"
    )
    fake = pathlib.Path("sabotage.py")
    findings = (
        _funcs_missing_log_param(offending, fake)
        + _log_iterated_into_finish(offending, fake)
        + _log_passed_to_propose_finish(offending, fake)
    )
    assert findings, "the checker failed to flag a module that literally does the forbidden thing"


def test_the_control_does_not_flag_prose_that_merely_names_the_finish_path() -> None:
    """The other half of `test_the_control_can_go_red`: a scanner that cannot *not* fire is useless.

    Found at R9 C2-R0, as a real false positive rather than a hypothetical one. `RuntimeLoop._record`
    carries a comment explaining that Core resolves a locator "on `propose_finish`", and the first
    version of `_funcs_missing_log_param` — which substring-matched against `ast.unparse(node)`, and
    `unparse` includes comments — flagged the method as being on the finish path even though its code
    never touches a completion proposal. The method does take an `ExecutionLog`, so the finding looked
    plausible; it was still wrong, and a control that fires on documentation is a control that gets
    switched off.

    Both halves are asserted here: a body whose *code* names the marker must be flagged, and a body
    where only a **comment or docstring** names it must not be.
    """
    fake = pathlib.Path("prose.py")
    prose_only = ast.parse(
        "from .log import ExecutionLog\n"
        "def _record(*, log: ExecutionLog, epoch: int):\n"
        '    """Core resolves a locator on propose_finish; refs never come from here."""\n'
        "    # core_event_id travels on propose_finish, as criterion_evidence_refs\n"
        "    log.append(epoch)\n"
    )
    assert not _funcs_missing_log_param(prose_only, fake), (
        "the scan flags documentation as if it were the prohibited coupling; it must read the AST's "
        "executable parts, not the source text"
    )

    executable = ast.parse(
        "from .log import ExecutionLog\n"
        "def _record(*, log: ExecutionLog, refs):\n"
        "    return self.core.propose_finish(criterion_evidence_refs=refs, authority_epoch=0)\n"
    )
    assert _funcs_missing_log_param(executable, fake), (
        "the scan missed an executable use of the marker; tightening it removed the finding it exists "
        "to make"
    )
