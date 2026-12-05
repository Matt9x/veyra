"""R1.6 §14 — exactly ONE semantic owner for loop/convergence bounds.

The owner's §14:

    "Add a control proving **one semantic owner** for loop/convergence bounds; a second hidden
     numeric termination site must fail the control. Do not simply grep one literal. Check the
     semantic paths that can terminate on a counter."

**Why a literal grep is not enough.** R1 Defect B was `turn > self.config.max_turns * 2`. A grep
for `max_turns * 2` would have caught that one spelling and missed every equivalent: `turn > 100`,
`budget * 3`, `attempts >= LIMIT`, `if turns_since_progress > N: break`. The defect is not a
literal, it is a **semantic shape** — a counter compared to a bound, whose result terminates the
loop. So this control enumerates that shape.

**The shape, precisely.** A "counter-driven termination site" is a comparison whose left-or-right
operand is a *counter* (a name in `turn`/`attempt`/`budget`/`step`/`iteration` family, or an
`Attribute` ending in one), against a bound, *inside a branch that exits the loop* (`break`,
`return`, or `raise`) or inside the Scheduler's `decide()` where it returns a terminal outcome.

**The legitimate site.** `Scheduler.decide()` owns it: one comparison, `turn >= max_turns`, feeding
`Terminate(BUDGET_EXHAUSTED, ...)`. Any *other* site found by this control is a second owner and
fails, whatever it is spelled.

**What this control deliberately permits.** Counting is not forbidden — only *terminating on* a
count is the Scheduler's prerogative. `finish_attempts += 1`, `turn += 1`, and a `Counter` used for
churn *detection* are all fine: they feed the Scheduler's decision rather than making one. The
control therefore looks for the comparison-plus-exit shape, not for arithmetic on counters.
"""

from __future__ import annotations

import ast
import pathlib
import re

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
RUNTIME_PKG = REPO_ROOT / "src" / "zonghe_runtime" / "runtime"

#: Name families that denote a loop counter or budget. A comparison against one of these is a
#: candidate bound, whatever the operator or the constant.
COUNTER_PATTERN = re.compile(
    r"(^|_)(turn|turns|attempt|attempts|step|steps|iteration|iterations|budget|tries|"
    r"retries|cycle|cycles|loop)(_|$)",
    re.IGNORECASE,
)

#: The single module permitted to own a counter-driven termination.
SEMANTIC_OWNER_MODULE = "scheduler.py"

#: The one comparison the owner uses. Recorded so a *change* to it is visible, not so it is
#: matched literally — the control accepts any comparison in the owner module.
OWNER_METHOD = "decide"

#: Node types that exit the enclosing loop or function.
EXIT_NODES = (ast.Break, ast.Return, ast.Raise)


def _counter_names_in(node: ast.AST) -> list[str]:
    """Every counter-family name mentioned anywhere in this expression."""
    found: list[str] = []
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and COUNTER_PATTERN.search(sub.id):
            found.append(sub.id)
        elif isinstance(sub, ast.Attribute) and COUNTER_PATTERN.search(sub.attr):
            found.append(sub.attr)
    return found


def _is_counter(node: ast.AST) -> bool:
    """True if this expression mentions a loop counter or budget anywhere.

    Deliberately broad: `turn > 100`, `self.config.max_turns * 2`, and `attempts >= LIMIT` must all
    register, because a detector that only recognises the *shape of the spelling* rather than the
    *names involved* is exactly the "one literal grep" the owner's §14 forbids.
    """
    return bool(_counter_names_in(node))


#: Names whose mention in a returned expression means the branch produces a *terminal* outcome
#: rather than a step. A counter comparison that returns a step (or a motivator, or `None`) is
#: detection, not termination.
TERMINAL_OUTCOME_MARKERS: tuple[str, ...] = (
    "Terminate(",
    "StopForSafety(",
    "RunOutcome.",
    "Break",
)


def _returns_terminal(stmt: ast.stmt) -> bool:
    """True if this statement exits *terminally* — it returns/raises/breaks.

    `return None` and `return (kind, motivator)` are NOT terminal: they are a helper handing back
    a value the Scheduler will interpret. Only a return whose value names a terminal outcome, or a
    bare `break`/`raise`, ends the loop.
    """
    for sub in ast.walk(stmt):
        if isinstance(sub, ast.Break):
            return True
        if isinstance(sub, ast.Raise):
            return True
        if isinstance(sub, ast.Return):
            if sub.value is None:
                # `return` with no value inside a loop exits the function — that IS terminal for
                # the loop this control cares about only when the function *is* the loop. For a
                # helper it is not. Treat it as terminal only outside the scheduler's helpers,
                # which the caller distinguishes; conservatively, accept it here.
                return True
            value_src = ast.unparse(sub.value)
            if any(marker in value_src for marker in TERMINAL_OUTCOME_MARKERS):
                return True
            # A return of a plain value (a tuple, a `None` literal, an int) is not terminal.
            return False
    return False


def _exits_loop(stmt: ast.stmt) -> bool:
    """True if executing this statement terminates the loop."""
    return _returns_terminal(stmt)


def _enclosing_function(tree: ast.Module) -> dict[int, str]:
    """Map every node's lineno to the name of the innermost function containing it."""
    owner: dict[int, str] = {}
    for func in ast.walk(tree):
        if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for child in ast.walk(func):
            lineno = getattr(child, "lineno", None)
            if lineno is None:
                continue
            # Innermost wins: a nested def overwrites its parent's entry for its own lines.
            owner[lineno] = func.name
    return owner


def _is_len_measurement(node: ast.AST) -> bool:
    """True if this expression calls ``len(...)`` -- a size measurement, not progress."""
    return any(
        isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name) and sub.func.id == "len"
        for sub in ast.walk(node)
    )


def _mentions_type_check(test: ast.expr) -> bool:
    """(kept for the v1 call sites below) True if the test calls ``type(...)``.

    Since the v2 amendment the type-check shape no longer poisons the WHOLE test: a
    constructor guard and a real loop bound can share one ``if`` only as siblings, and the
    per-comparison analysis decides each on its own shape.
    """
    return any(
        isinstance(s, ast.Call) and isinstance(s.func, ast.Name) and s.func.id == "type"
        for s in ast.walk(test)
    )


def _is_bare_counter(node: ast.AST) -> bool:
    """True if this node is itself a counter-family Name (not deep inside one).

    R20 refinement: a bare name is a counter only when it is loop-progress vocabulary --
    not a config bound (``max_*``/``min_*``), not a size (``*bytes``/``*size``), and not
    an identity (``*_id``). Those suffix/prefix families name the OTHER side of a bound.
    """
    if not isinstance(node, ast.Name):
        return False
    name = node.id.lower()
    if not COUNTER_PATTERN.search(node.id):
        return False
    if name.startswith(("max_", "min_")):
        return False
    if name.endswith(("bytes", "size", "_id", "id")) and name not in ("id",):
        return False
    return True


def _counter_side(node: ast.AST) -> bool:
    """True if this operand can be the PROGRESS side of a bound comparison.

    Either a bare counter name, or arithmetic over one (``turn + 1``) with no call
    anywhere inside -- a measurement (``len(...)``) or a derived quantity with calls is
    a size, not a loop counter.
    """
    if _is_bare_counter(node):
        return True
    if isinstance(node, ast.BinOp):
        return not _is_len_measurement(node) and not any(
            isinstance(sub, ast.Call) for sub in ast.walk(node)
        ) and any(_is_bare_counter(sub) for sub in ast.walk(node))
    return False


def _segments(compare: ast.Compare):
    """Yield every (op, left, right) pair of a possibly chained comparison."""
    operands = [compare.left, *compare.comparators]
    for index, op in enumerate(compare.ops):
        yield op, operands[index], operands[index + 1]


def _is_numeric_bound_comparison(test: ast.expr) -> bool:
    """True if this test expression contains a *numeric loop-bound* comparison.

    The v2 shape, per comparison segment (chained comparisons included):
    - an ordering op, or an equality op whose other side is not a string literal
      (``attempts == max_attempts`` terminates; ``tool_id == 'apply_patch'`` is a
      domain dispatch and is not);
    - one side is counter progress (a bare counter name or call-free arithmetic over
      one) and NEITHER side measures with ``len(...)``;
    - identity/state checks (``is``/``is not``/``in``) and string equality are domain
      logic, not loop termination;
    - ``type(...)`` conjuncts no longer poison the whole test: a validation guard and a
      real bound are decided per segment, so ``type(n) is int and turn > 100`` still
      registers the bound while ``type(max_evidence_per_turn) is not int or
      max_evidence_per_turn < 1`` still does not (``max_*`` is bound vocabulary).
    """
    for node in ast.walk(test):
        if not isinstance(node, ast.Compare):
            continue
        for op, left, right in _segments(node):
            if isinstance(op, (ast.Is, ast.IsNot, ast.In, ast.NotIn)):
                continue
            if isinstance(op, (ast.Eq, ast.NotEq)):
                if any(isinstance(side, ast.Constant) and isinstance(side.value, str)
                       for side in (left, right)):
                    continue
            if _is_len_measurement(left) or _is_len_measurement(right):
                continue
            if not (_counter_side(left) or _counter_side(right)):
                continue
            if isinstance(op, (ast.Gt, ast.GtE, ast.Lt, ast.LtE, ast.Eq, ast.NotEq)):
                return True
    return False


def _termination_sites(tree: ast.Module, path: pathlib.Path) -> list[str]:
    """Find every counter-comparison that can terminate the loop."""
    sites: list[str] = []
    owners = _enclosing_function(tree)

    for node in ast.walk(tree):
        if not isinstance(node, (ast.If, ast.While)):
            continue

        test = node.test
        # The comparison must involve a counter on one side.
        if not _is_counter(test):
            continue

        # ...and it must be a *numeric* bound on that counter — the shape that can actually
        # terminate an agent loop. Identity checks on domain objects, input-validation guards,
        # and measured-size comparisons are domain logic, not loop termination (R19 D2 precise
        # detector amendment; three sabotage controls and the retired-bound probe stay red).
        if not _is_numeric_bound_comparison(test):
            continue

        # It must be a *bound* comparison, not a truthiness test on a counter.
        comparisons = [n for n in ast.walk(test) if isinstance(n, ast.Compare)]
        if not comparisons:
            continue

        fn = owners.get(node.lineno, "<module>")
        in_owner = path.name == SEMANTIC_OWNER_MODULE and fn == OWNER_METHOD

        # Where does the branch lead?
        body_exits = any(_exits_loop(s) for s in node.body)
        orelse_exits = any(_exits_loop(s) for s in node.orelse)

        if not (body_exits or orelse_exits):
            # A comparison that cannot leave the loop is not a termination site.
            continue

        if in_owner:
            # The legitimate owner. Record it so it is visible in output, but do not fail.
            sites.append(
                f"OWNER {path.name}:{node.lineno} {fn}() {ast.unparse(test)}"
            )
            continue

        sites.append(
            f"VIOLATION {path.name}:{node.lineno} {fn}() {ast.unparse(test)} "
            f"-> exits via {'body' if body_exits else 'orelse'}"
        )

    return sites


def collect_sites() -> tuple[list[str], list[str]]:
    owners: list[str] = []
    violations: list[str] = []
    for path in sorted(RUNTIME_PKG.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for site in _termination_sites(tree, path):
            (owners if site.startswith("OWNER") else violations).append(site)
    return owners, violations


# ======================================================================================
# The control
# ======================================================================================


def test_exactly_one_semantic_owner_of_the_loop_bound() -> None:
    """§14 — one owner. Any second counter-driven termination site fails this."""
    owners, violations = collect_sites()

    assert violations == [], (
        "a second semantic owner of the loop bound exists. §12/§14 require the Scheduler to be "
        "the ONLY owner:\n  " + "\n  ".join(violations)
    )
    assert len(owners) == 1, (
        f"expected exactly one counter-driven termination site, found {len(owners)}:\n  "
        + "\n  ".join(owners)
    )
    assert OWNER_METHOD in owners[0], owners[0]


def test_the_retired_second_bound_is_gone() -> None:
    """Defect B specifically: the `turn > max_turns * 2` fallback must not return."""
    loop_src = (RUNTIME_PKG / "loop.py").read_text(encoding="utf-8")
    # Compare on the parse, not on a substring, so a reformat cannot hide it.
    tree = ast.parse(loop_src)
    for node in ast.walk(tree):
        if isinstance(node, ast.Compare):
            src = ast.unparse(node).replace(" ", "")
            if "max_turns*2" in src or "max_turns*3" in src:
                raise AssertionError(
                    f"the deleted second bound is back at line {node.lineno}: "
                    f"{ast.unparse(node)}"
                )
    # And the removal must be recorded, not silently vanished (D11 / §15).
    assert "UNREGISTERED second bound" in loop_src, (
        "the retired bound's D11 record is missing from loop.py"
    )


def test_the_control_can_go_red() -> None:
    """§20 — prove the detector reaches the seam.

    Three sabotages, because a shape detector can be blind in several different ways: it might
    miss a plain second bound, a *scaled* one (the actual Defect B spelling), or a bound whose
    exit is a bare `break`. It must also NOT flag the legitimate owner.
    """
    # 1. A plain second bound in the loop, exiting terminally.
    plain = ast.parse(
        "def run(self):\n"
        "    while True:\n"
        "        if turn > 100:\n"
        "            return RunResult(outcome=RunOutcome.TERMINATED)\n"
    )
    assert _termination_sites(plain, pathlib.Path("loop.py")), (
        "the detector missed a plain second bound"
    )

    # 2. The scaled bound — the actual Defect B spelling, with a bare break.
    scaled = ast.parse(
        "def run(self):\n"
        "    while True:\n"
        "        if turn > self.config.max_turns * 2:\n"
        "            break\n"
    )
    found = _termination_sites(scaled, pathlib.Path("loop.py"))
    assert found, "the detector missed the scaled bound (the actual Defect B spelling)"
    assert any("VIOLATION" in s for s in found), found

    # 3. A third spelling with a different counter family entirely — the point of a *semantic*
    #    check rather than a literal one.
    other = ast.parse(
        "def run(self, budget):\n"
        "    while True:\n"
        "        if attempts >= budget:\n"
        "            raise RuntimeError('bound')\n"
    )
    assert _termination_sites(other, pathlib.Path("loop.py")), (
        "the detector is matching spellings, not the semantic shape"
    )

    # 4. It must NOT flag the legitimate owner, or every run would be a failure.
    owner = ast.parse(
        "def decide(self, turn):\n"
        "    if turn >= self.config.max_turns:\n"
        "        return Terminate(kind=BUDGET)\n"
    )
    owners, violations = [], []
    for site in _termination_sites(owner, pathlib.Path("scheduler.py")):
        (owners if site.startswith("OWNER") else violations).append(site)
    assert not violations, f"the detector flagged the legitimate owner: {violations}"
    assert owners, "the detector failed to recognise the legitimate owner"

    # 5. And it must NOT flag counter *detection* that cannot terminate — the false positive the
    #    first version of this control produced.
    detection = ast.parse(
        "def _repeated_step(self, recent):\n"
        "    if len(recent) < self.config.repeated_step_limit:\n"
        "        return None\n"
        "    return None\n"
    )
    assert not _termination_sites(detection, pathlib.Path("scheduler.py")), (
        "the detector flagged non-terminal counter detection as a bound owner"
    )
