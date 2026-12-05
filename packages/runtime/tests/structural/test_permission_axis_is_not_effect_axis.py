"""§18 — the permission axis is NOT the effect axis, and the two cannot be interchanged.

The owner's §18:

    "Keep the R0 distinction: permission category is not recovery/effect class. Example: a command
     may be allowed but still NON_IDEMPOTENT for settlement. Or: a read may require permission but
     be SAFE_TO_RETRY for recovery. Add a structural test preventing one enum from being used as
     the other."

**Why this is a structural control and not a contract test.** The failure it prevents is not a
runtime behaviour that can be exercised — it is a *future edit* that swaps two enums and still
type-checks because both are `str`-valued. No amount of behavioural testing catches that, because
the mistake is in the code that has not been written yet. Only a source-level property does.

**What "used as the other" means here, concretely.** Three evasions, all checked:

1. **Shared member values.** If `PermissionClass.COMMAND == "command"` also appeared as an
   `EffectClass` value, a caller could pass one where the other is expected and it would silently
   work. Asserted disjoint.
2. **Positional/keyword confusion at a declaration site.** `ToolRegistration` takes both; a
   swapped call would be accepted because both are enums. The control asserts the field *names*
   on `ToolRegistration` and that each is annotated with its own type, so a swap is a type error
   under a checker and a visible diff regardless.
3. **A derived value crossing over.** `policy_for` must take an `EffectClass` and must NOT accept
   a `PermissionClass`-shaped value. Asserted by attempting the wrong call.

The two enums are also asserted to be **different types**, so `isinstance` cannot be true for both.
"""

from __future__ import annotations

import ast
import pathlib

import pytest

from zonghe_runtime.runtime.effect_class import (
    PINNED_EFFECT_CLASSES,
    PINNED_PERMISSION_CLASSES,
    EffectClass,
    PermissionClass,
    RecoveryPolicy,
    policy_for,
)
from zonghe_runtime.runtime.tools import ToolRegistration

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
EFFECT_MODULE = REPO_ROOT / "src" / "zonghe_runtime" / "runtime" / "effect_class.py"


# ======================================================================================
# 1. The vocabularies are disjoint — no value can be passed for the other
# ======================================================================================


def test_the_two_axes_share_no_member_value() -> None:
    """A shared value would let one enum satisfy the other's slot silently.

    This is the concrete mechanism by which "one enum is used as the other" would work. Both are
    `str`-valued enums, so a shared value is the difference between a caught mistake and a silent
    one.
    """
    effect_values = {m.value for m in EffectClass}
    permission_values = {m.value for m in PermissionClass}
    overlap = effect_values & permission_values

    assert not overlap, (
        f"the permission axis and the effect axis share values {sorted(overlap)!r}. §18 requires "
        "them to be distinct: a command may be ALLOWED and still NON_IDEMPOTENT, so the same word "
        "must never answer both questions."
    )


def test_the_two_axes_are_different_types() -> None:
    """`isinstance` must never be true for both, so a type-based dispatch cannot confuse them."""
    command = PermissionClass.COMMAND
    assert not isinstance(command, EffectClass)
    assert not isinstance(EffectClass.NON_IDEMPOTENT_COMMAND, PermissionClass)


def test_pinned_lists_are_disjoint_and_match_the_enums() -> None:
    """The frozen lists record the vocabulary; the enums must equal them, and stay disjoint."""
    assert tuple(m.name for m in EffectClass) == PINNED_EFFECT_CLASSES
    assert tuple(m.value for m in PermissionClass) == PINNED_PERMISSION_CLASSES
    assert not (set(PINNED_EFFECT_CLASSES) & set(PINNED_PERMISSION_CLASSES))


# ======================================================================================
# 2. The declaration site names both fields explicitly and types them apart
# ======================================================================================


def test_tool_registration_keeps_the_two_fields_distinct() -> None:
    """A swapped `ToolRegistration(...)` call must be impossible to make silently.

    Both fields are enum-typed, so without a check a caller could pass the permission class as the
    effect class and get a valid-looking registration. This asserts the fields exist under their
    own names and hold their own types, so a swap is a type error rather than a wrong value.
    """
    reg = ToolRegistration(
        tool_id="read-file",
        effect_class=EffectClass.PURE_READ,
        permission_class=PermissionClass.READ,
    )
    assert isinstance(reg.effect_class, EffectClass)
    assert isinstance(reg.permission_class, PermissionClass)

    # And the annotations are the two distinct types, read from the source rather than recalled.
    tree = ast.parse((REPO_ROOT / "src" / "zonghe_runtime" / "runtime" / "tools.py").read_text(encoding="utf-8"))
    cls = next(n for n in ast.walk(tree) if isinstance(n, ast.ClassDef) and n.name == "ToolRegistration")
    ann = {
        st.target.id: ast.unparse(st.annotation)
        for st in cls.body
        if isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name)
    }
    assert ann.get("effect_class") == "EffectClass", ann
    assert ann.get("permission_class") == "PermissionClass", ann


# ======================================================================================
# 3. The derived policy takes an EffectClass and refuses a permission value
# ======================================================================================


def test_policy_lookup_takes_the_effect_axis_only() -> None:
    """`policy_for` is total over `EffectClass` and does not answer a permission question.

    Passing a `PermissionClass.COMMAND` value must fail — because "command" is not a class, it is
    an authorisation granularity. This is the §18 example made executable: a command may be
    allowed and still not be retryable, so asking the policy function about "command" cannot have
    an answer.
    """
    for member in EffectClass:
        assert policy_for(member) in set(RecoveryPolicy)

    with pytest.raises(KeyError):
        policy_for(PermissionClass.COMMAND)  # type: ignore[arg-type]


def test_the_separation_is_visible_in_production_source() -> None:
    """Both enums are defined in the same module precisely so the separation is reviewable.

    A weaker but useful check: the module must *say* it is a mirror of Core's two axes, so a
    reader edits it knowing the rule. This guards against the enums drifting apart silently in a
    future round.
    """
    src = EFFECT_MODULE.read_text(encoding="utf-8")
    assert "class PermissionClass" in src
    assert "class EffectClass" in src
    assert "CORE_PIN" in src
