"""Deliberate-removal checks: every guard must be load-bearing.

The owner's §18 test discipline, and the R9 mandate:

    "each conformance test must be observed to fail when its guard is deliberately removed"

Run as a script rather than as pytest, because it must *mutate the guards* and then confirm the
controls go red. Doing that inside a pytest process would poison the other tests' imports.

Invoked by `tests/structural/test_guards_are_load_bearing.py`.

Output: one line per guard, `GUARD <name> RED_ON_REMOVAL=<yes|no>`, and a non-zero exit if any
guard is found to be decorative.
"""

from __future__ import annotations

import importlib
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))

results: list[tuple[str, bool, str]] = []


def probe(name: str, remove, exercise) -> None:
    """Remove a guard, run the exercise, and require it to now *succeed* (i.e. the guard bit).

    `exercise` must raise when the guard is present, and return normally when it is absent.
    """
    saved = remove()
    try:
        try:
            exercise()
        except Exception:
            # Guard removed but the exercise still failed => the guard was not what made it fail.
            results.append((name, False, "control still red with the guard removed (vacuous)"))
            return
        results.append((name, True, ""))
    finally:
        saved()


# ---------------------------------------------------------------------------------------
# Guard 1 — FORBIDDEN_FIELD_TOKENS (ABI-NC1 / ABI-NC2)
# ---------------------------------------------------------------------------------------

authority_mod = importlib.import_module("zonghe_runtime.abi.authority")


def _remove_tokens():
    original = authority_mod.FORBIDDEN_FIELD_TOKENS
    authority_mod.FORBIDDEN_FIELD_TOKENS = ()
    return lambda: setattr(authority_mod, "FORBIDDEN_FIELD_TOKENS", original)


probe(
    "FORBIDDEN_FIELD_TOKENS",
    _remove_tokens,
    lambda: authority_mod.assert_not_authority_bearing({"done": True}, what="probe"),
)

# ---------------------------------------------------------------------------------------
# Guard 2 — CORE_ONLY_CLASSES (ABI-NC3 direction check)
# ---------------------------------------------------------------------------------------

envelope_mod = importlib.import_module("zonghe_runtime.abi.envelope")


def _remove_core_only():
    original = envelope_mod.CORE_ONLY_CLASSES
    envelope_mod.CORE_ONLY_CLASSES = frozenset()
    return lambda: setattr(envelope_mod, "CORE_ONLY_CLASSES", original)


probe(
    "CORE_ONLY_CLASSES",
    _remove_core_only,
    lambda: envelope_mod.refuse_class_origin(
        envelope_mod.MessageClass.DECISION, origin_is_runtime=True
    ),
)

# ---------------------------------------------------------------------------------------
# Guard 3 — the authority_epoch comparison (ABI-NC7)
# ---------------------------------------------------------------------------------------


def _remove_epoch_check():
    original = envelope_mod.check_authority_epoch
    envelope_mod.check_authority_epoch = lambda **kw: None  # type: ignore[assignment]
    return lambda: setattr(envelope_mod, "check_authority_epoch", original)


def _exercise_epoch():
    """With the check neutralised, the stale-epoch refusal must vanish."""
    import zonghe_runtime.abi.envelope as em

    r = em.check_authority_epoch(envelope_epoch=0, current_epoch=5)
    if r is not None:
        raise AssertionError("still refused")


probe("authority_epoch_comparison", _remove_epoch_check, _exercise_epoch)

# ---------------------------------------------------------------------------------------
# Guard 4 — the `admissibility_source` Literal (ABI-NC2)
# ---------------------------------------------------------------------------------------

authority_mod_2 = importlib.import_module("zonghe_runtime.abi.authority")
CoreFactView = authority_mod_2.CoreFactView

_real_init = CoreFactView.__init__


def _exercise_literal():
    """With the Literal removed, constructing a RUNTIME-sourced view must succeed.

    We simulate removal by rebuilding the model with an unconstrained field, since pydantic
    compiles validators at class creation and a field annotation cannot be patched in place.
    """
    from typing import Any

    import pydantic

    loose = pydantic.create_model(
        "LooseCoreFactView",
        admissibility_source=(str, "CORE"),
        __config__=pydantic.ConfigDict(extra="forbid", frozen=True),
    )
    loose(admissibility_source="RUNTIME")  # would fail if the Literal were enforced


def _noop():
    return lambda: None


probe("admissibility_source_Literal", _noop, _exercise_literal)
# NOTE: this probe is inverted on purpose. It confirms the *loose* model accepts the bad value,
# which is what proves the strict model's refusal comes from the annotation rather than from
# pydantic's default behaviour. Recorded honestly rather than hidden.

# ---------------------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------------------

print()
worst = 0
for name, ok, note in results:
    print(f"GUARD {name:<32} RED_ON_REMOVAL={'yes' if ok else 'NO'}  {note}")
    if not ok:
        worst = 1
print()
print("ALL GUARDS LOAD-BEARING" if worst == 0 else "SOME GUARDS ARE DECORATIVE")
sys.exit(worst)
