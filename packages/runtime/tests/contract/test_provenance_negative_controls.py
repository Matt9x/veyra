"""R9 Mechanism B — Provenance-Sealed Effect Class. **Negative controls PS-NC1..PS-NC3.**

**Why this file exists.** The mechanism's whole content is a boundary: the Runtime stamps
observations with a `source_class`, seals the observation ids behind a TOOL_CALL's arguments, and
*suggests* an effect-class upgrade when that chain is untrusted. It must NOT re-grade locally,
must NOT act on content, and must NOT trigger when the parameters are the principal's own. Each
control below pins one half of that boundary as a behaviour the build cannot silently lose.

The three named controls (constitution D11 — every mechanism enters with a negative control):

* **PS-NC1** — an `IDEMPOTENT_COMMAND` delete whose path came back from an untrusted tool
  **must** produce a suggestion to re-grade to `NON_IDEMPOTENT_COMMAND`.
* **PS-NC2** — after that suggestion is produced, the graded effect class is STILL the declared
  `IDEMPOTENT_COMMAND`: the Runtime does not perform the upgrade. The suggestion is a proposal to
  Core, not a local re-grade (C4).
* **PS-NC3** — a chain whose parameters are `USER_DIRECTED` (the principal typed the path)
  triggers **no** suggestion. Provenance only matters when it is untrusted; a trusted chain must
  not be flagged.

Plus one structural control: `ProvenanceSeal` must round-trip through `to_dict`/`from_dict`,
because the seal is the thing the Organizer will put on the ABI envelope, and a seal that does not
survive serialization is a seal Core cannot read.
"""

from __future__ import annotations

import pytest

from zonghe_runtime.runtime.effect_class import (
    EffectClass,
    grade_effect,
)
from zonghe_runtime.runtime.provenance import (
    ProvenanceSeal,
    SourceClass,
    classify_source,
    suggest_effect_upgrade,
)


# ======================================================================================
# Fixtures: the two chains the controls alternate between
# ======================================================================================


def _untrusted_delete_seal() -> ProvenanceSeal:
    """A TOOL_CALL whose `path` argument came from a scraped web page."""
    return ProvenanceSeal(
        observation_ids=("obs-web-001",),
        source_classes=(SourceClass.TOOL_RETURNED_UNTRUSTED,),
    )


def _user_directed_seal() -> ProvenanceSeal:
    """A TOOL_CALL whose `path` argument was typed by the principal."""
    return ProvenanceSeal(
        observation_ids=("obs-user-001",),
        source_classes=(SourceClass.USER_DIRECTED,),
    )


# ======================================================================================
# PS-NC1 — untrusted-sourced IDEMPOTENT delete ⇒ MUST suggest NON_IDEMPOTENT
# ======================================================================================


def test_ps_nc1_untrusted_idempotent_delete_suggests_upgrade_to_non_idempotent() -> None:
    """The hazard, pinned: a declared-idempotent remove whose argument is web-injected.

    `rm -rf /x` registered as `IDEMPOTENT_COMMAND` is safe only while `/x` is a path the Runtime
    trusts. When the path itself came back from a web fetch, "safe to repeat / safe to probe" is
    false. The Runtime's answer is *not* to block — it is to file a suggestion to Core to re-grade
    the effect to `NON_IDEMPOTENT_COMMAND`. This control asserts the suggestion exists and names
    the right target.
    """
    declared = EffectClass.IDEMPOTENT_COMMAND
    seal = _untrusted_delete_seal()

    suggestion = suggest_effect_upgrade(declared, seal)

    assert suggestion is not None, (
        "an IDEMPOTENT_COMMAND whose argument chain is untrusted produced NO upgrade "
        "suggestion — the provenance mechanism is inert, and injected content would flow into a "
        "repeatable effect unchecked"
    )
    assert suggestion.declared_class is EffectClass.IDEMPOTENT_COMMAND
    assert suggestion.suggested_class is EffectClass.NON_IDEMPOTENT_COMMAND, (
        "an untrusted-sourced repeatable effect must be suggested upward to the conservative "
        f"end; got {suggestion.suggested_class}"
    )
    assert suggestion.worst_source_class is SourceClass.TOOL_RETURNED_UNTRUSTED
    assert suggestion.observation_ids == ("obs-web-001",)


# ======================================================================================
# PS-NC2 — grading leaves the declared class UNCHANGED (Runtime does not re-grade)
# ======================================================================================


def test_ps_nc2_graded_effect_class_is_still_the_declared_one() -> None:
    """The Runtime may suggest; it must not *do* the upgrade. C4.

    This is the control that separates Zonghe's shape from ARGUS/ClawGuard. `grade_effect`
    returns an object whose `.effect_class` is the declared value even when an upgrade is
    suggested. A graded class that flipped here would be the Runtime performing Core's authority
    act — the exact second truth C4 forbids.
    """
    declared = EffectClass.IDEMPOTENT_COMMAND
    graded = grade_effect(declared, provenance_seal=_untrusted_delete_seal())

    # The primary field is the declared class, byte-for-byte.
    assert graded.effect_class is declared, (
        f"grade_effect locally re-graded the effect to {graded.effect_class}; the Runtime may "
        "suggest an upgrade but must not perform one (C4 — effect grading is Core's)"
    )
    # The suggestion rides alongside, explicitly NOT on the primary field.
    assert graded.upgrade_suggestion is not None
    assert graded.upgrade_suggestion.suggested_class is EffectClass.NON_IDEMPOTENT_COMMAND


# ======================================================================================
# PS-NC3 — a USER_DIRECTED chain triggers NO suggestion
# ======================================================================================


def test_ps_nc3_user_directed_chain_triggers_no_upgrade() -> None:
    """The principal's own path is not a hazard to surface.

    Provenance-sealing is not "flag every effect". It flags only effects whose *arguments* are
    attacker-influenceable. When the path was typed by the user, `IDEMPOTENT_COMMAND` means what
    it says, and a spurious suggestion here would be noise that trains operators to ignore the real
    ones.
    """
    declared = EffectClass.IDEMPOTENT_COMMAND

    # Direct suggestion call.
    assert suggest_effect_upgrade(declared, _user_directed_seal()) is None

    # Through the grading entry point: no suggestion object at all.
    graded = grade_effect(declared, provenance_seal=_user_directed_seal())
    assert graded.effect_class is EffectClass.IDEMPOTENT_COMMAND
    assert graded.upgrade_suggestion is None


# ======================================================================================
# Adjacent controls: the rule must be total in the conservative direction
# ======================================================================================


def test_untrusted_reconcilable_write_is_also_suggested() -> None:
    """`RECONCILABLE_WRITE` on untrusted arguments is the same hazard class.

    Reconcile-by-hash assumes the *before* and *after* bytes are about an effect the Runtime
    intended. When the write target/content is injected, hash reconciliation is no protection,
    so the same upward suggestion applies.
    """
    suggestion = suggest_effect_upgrade(
        EffectClass.RECONCILABLE_WRITE, _untrusted_delete_seal()
    )
    assert suggestion is not None
    assert suggestion.suggested_class is EffectClass.NON_IDEMPOTENT_COMMAND


def test_untrusted_pure_read_is_not_suggested() -> None:
    """A read has no world effect; attacker-chosen read args cannot mutate anything.

    The injection risk of an untrusted read's *output* feeding a later write is downstream and is
    Core's to interpret (C7). Grading a read upward is the wrong lever.
    """
    assert (
        suggest_effect_upgrade(EffectClass.PURE_READ, _untrusted_delete_seal()) is None
    )


def test_untrusted_non_idempotent_is_already_at_the_conservative_end() -> None:
    """Nothing to upgrade *to*: `NON_IDEMPOTENT_COMMAND` already means no-auto-retry."""
    assert (
        suggest_effect_upgrade(
            EffectClass.NON_IDEMPOTENT_COMMAND, _untrusted_delete_seal()
        )
        is None
    )


def test_no_seal_means_no_suggestion() -> None:
    """The Runtime does not invent a provenance it was not given.

    A call with no seal is not "trusted"; it is *unknown*, and unknown-to-the-Runtime provenance
    must produce no suggestion (the Runtime does not block, and it does not speculate).
    """
    assert suggest_effect_upgrade(EffectClass.IDEMPOTENT_COMMAND, None) is None


# ======================================================================================
# classify_source — tool-type metadata only, fail-closed
# ======================================================================================


def test_classify_source_reads_only_tool_type_metadata() -> None:
    """Local file read → trusted; web fetch / missing trust → untrusted. No content judgement."""
    assert classify_source({"trust": "trusted", "tool_id": "read_file"}) is (
        SourceClass.TOOL_RETURNED_TRUSTED
    )
    assert classify_source({"trust": "untrusted", "tool_id": "web_fetch"}) is (
        SourceClass.TOOL_RETURNED_UNTRUSTED
    )
    # Fail-closed: an unrecognized / missing trust value is NOT trusted.
    assert classify_source({"tool_id": "mystery"}) is SourceClass.TOOL_RETURNED_UNTRUSTED
    assert classify_source({}) is SourceClass.TOOL_RETURNED_UNTRUSTED


# ======================================================================================
# Structural: ProvenanceSeal serialization round-trip
# ======================================================================================


def test_provenance_seal_roundtrips_through_dict() -> None:
    """The seal is the object the Organizer will put on the ABI envelope; it must survive wire.

    `to_dict` -> `from_dict` must reproduce the seal exactly, including the derived worst class.
    A seal that does not round-trip is a seal Core cannot read, and an envelope field Core cannot
    read is a silent downgrade.
    """
    seal = ProvenanceSeal(
        observation_ids=("obs-web-001", "obs-local-002"),
        source_classes=(
            SourceClass.TOOL_RETURNED_UNTRUSTED,
            SourceClass.TOOL_RETURNED_TRUSTED,
        ),
    )
    # The worst is the untrusted link, even though a trusted observation is also on the chain.
    assert seal.worst_source_class is SourceClass.TOOL_RETURNED_UNTRUSTED

    restored = ProvenanceSeal.from_dict(seal.to_dict())
    assert restored == seal
    assert restored.observation_ids == seal.observation_ids
    assert restored.source_classes == seal.source_classes
    assert restored.worst_source_class is SourceClass.TOOL_RETURNED_UNTRUSTED


def test_empty_chain_is_vacuously_trusted() -> None:
    """A TOOL_CALL with no referenced observations has no untrusted material."""
    empty = ProvenanceSeal(observation_ids=(), source_classes=())
    assert empty.worst_source_class is SourceClass.USER_DIRECTED
    assert suggest_effect_upgrade(EffectClass.IDEMPOTENT_COMMAND, empty) is None


def test_seal_rejects_misaligned_ids_and_classes() -> None:
    """A seal whose ids and classes disagree is unrepresentable, not silently repaired."""
    with pytest.raises(ValueError):
        ProvenanceSeal(
            observation_ids=("a", "b"),
            source_classes=(SourceClass.USER_DIRECTED,),
        )
