"""R4 §17/§43 — there is exactly **one** production model-input path, and it is the compiler's.

A structural control, because the property is about the shape of the source rather than the behaviour
of a run: §17 forbids leaving the old hand-built input beside the new ContextCompiler, and a behavioural
test cannot see a second construction site that happens never to be reached.

The retired representation is asserted absent by name (`frontier_digest_summary`, `requested_step`,
`recent_actions`), so re-introducing one of them — as a field, a parameter or an argument — fails here
rather than silently becoming a second channel §42's "the model does NOT receive a second competing
'what should I do?' source" would then be false about.
"""

from __future__ import annotations

import ast
import pathlib

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SRC = REPO_ROOT / "src" / "zonghe_runtime"
LOOP = SRC / "runtime" / "loop.py"

#: The R1-era fields R4 §43 retires. Their names are checked as **strings anywhere in production**, so
#: a keyword argument, a dataclass field and a local variable are all caught.
RETIRED_FIELDS = ("frontier_digest_summary", "requested_step", "recent_actions")


def _production_modules() -> list[pathlib.Path]:
    return sorted(p for p in SRC.rglob("*.py"))


def _trees() -> dict[pathlib.Path, ast.Module]:
    return {p: ast.parse(p.read_text(encoding="utf-8"), filename=str(p)) for p in _production_modules()}


def _call_sites(tree: ast.Module, name: str) -> list[int]:
    out: list[int] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        called = func.id if isinstance(func, ast.Name) else getattr(func, "attr", None)
        if called == name:
            out.append(node.lineno)
    return out


# ======================================================================================
# One construction site, in the loop
# ======================================================================================


def test_exactly_one_production_module_constructs_the_model_input() -> None:
    """§43 — *"exactly one production path constructs model-facing context."*"""
    sites: list[str] = []
    for path, tree in _trees().items():
        for lineno in _call_sites(tree, "ModelTurnInput"):
            sites.append(f"{path.relative_to(REPO_ROOT)}:{lineno}")

    assert len(sites) == 1, (
        f"expected exactly one production construction of `ModelTurnInput`, found {len(sites)}:\n  "
        + "\n  ".join(sites)
        + "\n§17/§43: the legacy path must be retired, not kept beside the compiler."
    )
    assert sites[0].startswith("src\\zonghe_runtime\\runtime\\loop.py") or sites[0].startswith(
        "src/zonghe_runtime/runtime/loop.py"
    ), sites


def test_exactly_one_production_callsite_compiles_context() -> None:
    """The compiler has one caller, and it is the loop's thin selection method."""
    sites: list[str] = []
    for path, tree in _trees().items():
        for lineno in _call_sites(tree, "compile_context"):
            sites.append(f"{path.relative_to(REPO_ROOT)}:{lineno}")
    assert len(sites) == 1, f"expected one `compile_context` call site in production, found {sites}"
    assert "loop.py" in sites[0], sites


def test_the_loop_hands_the_compiler_output_to_the_adapter_unchanged() -> None:
    """The frame the compiler returns is what the adapter receives — no re-summarising in between.

    Asserted on the AST: the local assigned from `_compile_context` is the same name used for the
    `ModelTurnInput` argument, so there is no step where the bytes could be rewritten.
    """
    tree = ast.parse(LOOP.read_text(encoding="utf-8"), filename=str(LOOP))
    frame_names: set[str] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Assign)
            and isinstance(node.value, ast.Call)
            and getattr(node.value.func, "attr", None) == "_compile_context"
        ):
            frame_names |= {t.id for t in node.targets if isinstance(t, ast.Name)}
    assert frame_names, "no assignment from `_compile_context` found in the loop"

    passed: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "ModelTurnInput":
            for kw in node.keywords:
                if kw.arg == "context" and isinstance(kw.value, ast.Name):
                    passed.add(kw.value.id)
    assert passed == frame_names, (
        f"the frame assigned from the compiler ({sorted(frame_names)}) is not the value passed to "
        f"`ModelTurnInput(context=...)` ({sorted(passed)}) — something rewrites the context in between"
    )


# ======================================================================================
# The retired representation is gone
# ======================================================================================


def test_the_retired_model_input_fields_are_absent_from_production() -> None:
    """§43 — the duplicate representation is retired, and its absence is asserted against **code**.

    A field kept "temporarily" would be a second channel the moment a caller read it, and the whole point
    of the compiled frame is that it is the *only* thing the model sees.

    The check walks identifiers rather than text, because `adapter.py` legitimately *names* the retired
    fields in the docstring that records the retirement — a textual scan would fail on its own
    explanation, which is the "control that fails on its own prose" mistake this project has hit twice.
    """
    offenders: list[str] = []
    for path, tree in _trees().items():
        vocabulary: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Name):
                vocabulary.add(node.id)
            elif isinstance(node, ast.Attribute):
                vocabulary.add(node.attr)
            elif isinstance(node, ast.keyword) and node.arg:
                vocabulary.add(node.arg)
            elif isinstance(node, ast.arg):
                vocabulary.add(node.arg)
            elif isinstance(node, ast.FunctionDef):
                vocabulary.add(node.name)
        offenders += [
            f"{path.relative_to(REPO_ROOT)}: {retired}"
            for retired in RETIRED_FIELDS
            if retired in vocabulary
        ]
    assert not offenders, (
        "the retired R1-era model-input fields are back in the production package as code://n  "
        + "\n  ".join(offenders)
        + "\n§43: retire the duplicate representation; do not regenerate it from the compiler as a "
        "second set of fields."
    )


def test_the_adapter_seam_type_carries_only_the_frame() -> None:
    """The seam's own shape: three fields, one of which is the compiled context."""
    from zonghe_runtime.runtime import ModelTurnInput

    assert set(ModelTurnInput.__dataclass_fields__) == {"run_id", "turn", "context"}, (
        f"`ModelTurnInput` carries {sorted(ModelTurnInput.__dataclass_fields__)}"
    )


def test_the_compiler_holds_no_state_between_calls() -> None:
    """`ADR-0001`: the compiler *"holds no state between calls"* — a class would be a place to keep a
    cache, a timeline or a second frontier, so the production surface must not offer one.
    """
    import inspect

    from zonghe_runtime.runtime import context as ctx

    source = inspect.getsource(ctx)
    tree = ast.parse(source)
    classes = [n.name for n in ast.walk(tree) if isinstance(n, ast.ClassDef)]
    for banned in ("ContextCompiler", "ContextCache", "ContextStore"):
        assert banned not in classes, (
            f"`{banned}` is a class in the compiler module. §19 requires a pure function with no state "
            f"between calls; a class is where a render cache or a hidden epoch timeline would live."
        )

    public = {n for n in dir(ctx) if not n.startswith("_")}
    assert "compile_context" in public
    assert not {n for n in public if "cache" in n.lower()}, (
        "the compiler module exposes a cache-shaped name (§47: if a cache is not required, do not "
        "create one)"
    )
