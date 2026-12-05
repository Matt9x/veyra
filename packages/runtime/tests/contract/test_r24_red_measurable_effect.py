"""R2.4 — the measurable-effect controls: "the effect happened" must be observable outside the Runtime.

The owner's §21/§22 (B9):

    "A timeout AFTER the effect. Expected: UNKNOWN, and the fact that the effect really happened
     must remain visible."

The owner's §14:

    "No absence of a response can prove absence of an effect."

---

## Why these controls exist, and their current polarity

R2.3 already made the *lifecycle* say `SETTLED_UNKNOWN` with a retained receipt, and
`test_r23_broker_lifecycle.py` covers that. What R2.3 did **not** do is make the claim *checkable*,
and B9's exit gate ("B9 passes") is a claim about the world, not about the state machine.

Every measurement R2.3 has is a self-report:

  - `DispatchResult.started` — the Broker's account of its own ordering;
  - `attempt.state` — the lifecycle's account of what it recorded;
  - `ToolOutcome.effect_receipt` — the *adapter's* account of what it did;
  - `DeterministicToolAdapter.invocations` — the adapter's list of calls the Broker made.

A runtime that was **wrong about whether the effect happened** is precisely the runtime whose
account of whether the effect happened is least trustworthy, and B9 exists because that is a real
failure mode rather than a hypothetical one. So the controls below assert a measurement that
**leaves the process**: a file on disk, read back by the test, after the adapter has been asked.

## POLARITY — read this before changing the file

`RED-1` and `RED-2` were written **red** (the adapter did not exist) and are now **green** (it
exists). The red→green *commits* that recorded that transition were lost in the 2026-09-23
history incident: see `docs/INCIDENT-R2-HISTORY-NOT-DURABLE.md`.

Per the owner's §15, code that predates the recovery baseline is qualified by **removal proof**
rather than by a preserved red commit. `RED-1` and `RED-2` were re-proved by deleting
`FileWriteAdapter` (class and export) and observing both fail with
`ImportError: cannot import name 'FileWriteAdapter'` — the same reading their headers always
described. The wording used is *"re-derived by executable removal proof after repository
recovery"*, never *"the red commit is preserved"*.

The names still say `red` because renaming them would erase the fact that they were the
pre-implementation controls for this stage; the docstring is where the polarity lives.
"""

from __future__ import annotations

import pytest

from zonghe_runtime.runtime import (
    DeterministicToolAdapter,
    EffectClass,
    PermissionClass,
    ToolRegistration,
    ToolRegistry,
)


# ======================================================================================
# R2.4-RED-1 — no adapter performs an effect that is observable outside the process
# ======================================================================================


def test_r24_red_the_only_effectful_adapter_measures_itself(tmp_path) -> None:
    """Was RED before `FileWriteAdapter`; GREEN now. Re-proved RED by removing the adapter.

    The precondition is that an effect *can* be produced at all today (the deterministic adapter
    does report an outcome), and that its evidence is in-process only — a list the Runtime itself
    appends to. The property asserted is the missing one: after asking an effectful adapter to do
    something, **a second observer can find evidence of the effect**.

    "A second observer" is modelled as the filesystem, because that is the cheapest thing that
    genuinely leaves the process. The test does not read the adapter's `invocations` for the
    effect; it reads `tmp_path`, and the adapter never sees `tmp_path` in an assertion.
    """
    # Precondition: the existing effectful-capable adapter can be asked, and reports an outcome.
    adapter = DeterministicToolAdapter(effects={"write-note": (("crit-1", "ev-1"),)})
    from zonghe_runtime.runtime import ToolInvocation

    outcome = adapter.invoke(
        ToolInvocation(attempt_id="a1", tool_id="write-note", args_digest="d1")
    )
    assert outcome.payload, "precondition: the adapter reports an outcome at all"

    # The gap: nothing it did is observable outside. `invocations` is the Runtime's own memory.
    assert not list(tmp_path.iterdir()), (
        "precondition: `tmp_path` starts empty, so a file appearing later is attributable"
    )

    # The property that must become true.
    from zonghe_runtime.runtime import FileWriteAdapter

    target = tmp_path / "note.txt"
    writer = FileWriteAdapter(path=target)
    writer.invoke(ToolInvocation(attempt_id="a2", tool_id="write-note", args_digest="d2"))

    assert target.exists(), (
        "no external observer can find any trace of the effect. §21/§22's B9 asks whether the "
        "effect *really happened*; a Runtime-side list cannot answer that, because the failure "
        "B9 models is the Runtime being wrong."
    )


# ======================================================================================
# R2.4-RED-2 — a duplicate effect is undetectable, so §19's no-retry claim is unfalsifiable
# ======================================================================================


def test_r24_red_a_duplicate_effect_is_undetectable(tmp_path) -> None:
    """Was RED before `FileWriteAdapter`; GREEN now. Re-proved RED by removing the adapter.

    §19 forbids automatic retry. Every control in `test_r23_broker_lifecycle.py` asserts that by
    counting `invocations` — which detects a *retry the Broker performed*, and cannot detect an
    effect that happened twice for any other reason (a duplicated dispatch path, a replayed
    attempt, a provider that called the adapter and then the loop did too).

    A control that cannot go red is a defect (§20); a *claim* whose falsifier cannot be constructed
    is the same defect one level up. So this asserts the missing falsifier: an effect whose
    repetition is visible.

    The mechanism is deliberately dull — an appending adapter — because the point is not the
    mechanism, it is that **repetition must be observable at all**.
    """
    # Precondition: the effect can be produced twice today, and the second call is a real call.
    adapter = DeterministicToolAdapter(effects={"write-note": (("crit-1", "ev-1"),)})
    from zonghe_runtime.runtime import ToolInvocation

    adapter.invoke(ToolInvocation(attempt_id="a1", tool_id="write-note", args_digest="d1"))
    adapter.invoke(ToolInvocation(attempt_id="a1", tool_id="write-note", args_digest="d1"))
    assert len(adapter.invocations) == 2, (
        "precondition: the adapter is asked twice, so a repetition really occurred"
    )

    # The property that must become true: two executions leave two observable marks.
    from zonghe_runtime.runtime import FileWriteAdapter

    target = tmp_path / "journal.txt"
    assert not target.exists(), "precondition: no journal yet"

    writer = FileWriteAdapter(path=target, append_per_invocation=True)
    writer.invoke(ToolInvocation(attempt_id="a1", tool_id="write-note", args_digest="d1"))
    after_one = target.read_text(encoding="utf-8")
    writer.invoke(ToolInvocation(attempt_id="a1", tool_id="write-note", args_digest="d1"))
    after_two = target.read_text(encoding="utf-8")

    assert after_two != after_one, (
        "a duplicate execution left no observable difference in the world, so §19's 'no automatic "
        "retry' is asserted rather than measured — and a claim with no constructible falsifier is "
        "the §20 defect one level up."
    )
    assert after_two.count("\n") == 2, (
        f"expected exactly two marks for two invocations, got: {after_two!r}"
    )


# ======================================================================================
# R2.4-RED-3 — the effectful adapter's receipt is derived from the effect, and can go red
# ======================================================================================
#
# **This slot held a different control first, and the first one was a defect.** The earlier draft
# asserted "some registration in the suite declares a non-read effect class". Measured with the
# implementation removed, it **passed** — `test_r22_authorization_binding.py` already declares a
# `NON_IDEMPOTENT_COMMAND` (its `_attempt_for` helper), so the control was green before R2.4 wrote a
# line. A control that is green before the change it is supposed to gate is not a red control at
# all; it measures a property that was already true, which is the §20 defect in its cheapest form.
#
# It was found by actually removing the implementation and running the file, which is the only
# reliable way to learn this — reading the control would not have revealed it, because the assertion
# *looks* like a statement about R2.4.
#
# The replacement is a **removal proof** instead of a red reading, which is the stronger form and
# the one R2.3 already uses for two of its controls: it takes the working adapter and removes the
# property under test, then requires the removal to be observable. That works without needing the
# pre-implementation commit — which matters now, because there is no pre-implementation commit (see
# `docs/INCIDENT-R2-HISTORY-NOT-DURABLE.md`).


def test_r24_the_receipt_is_derived_from_the_effect_not_asserted_beside_it(tmp_path) -> None:
    """The receipt must be *caused* by the write. Proved by making the write fail.

    §22 requires that the fact "the effect really happened" survive the loss of the
    acknowledgement. A receipt that is constructed from the request rather than read back from the
    world satisfies that on the happy path and lies on every other path — it would report a receipt
    for a write that never landed.

    The sabotage is the cheapest possible one: point the adapter at a path whose parent directory
    does not exist, so the write raises. A receipt built from the template would still be returned;
    a receipt derived from `stat()` cannot be, because there is nothing to stat. The control
    therefore fails if the receipt is decorative.
    """
    from zonghe_runtime.runtime import FileWriteAdapter, ToolInvocation

    # Precondition: the normal case produces a receipt that matches the file on disk.
    target = tmp_path / "effect.txt"
    adapter = FileWriteAdapter(path=target)
    outcome = adapter.invoke(
        ToolInvocation(attempt_id="a1", tool_id="write-note", args_digest="d1")
    )
    assert outcome.effect_receipt, "precondition: a receipt is produced at all"
    written_bytes = target.stat().st_size
    assert str(written_bytes) in outcome.effect_receipt, (
        f"the receipt does not carry the on-disk size ({written_bytes}B): "
        f"{outcome.effect_receipt!r}. A receipt that does not correspond to the filesystem cannot "
        "distinguish a real effect from a claimed one."
    )

    # The sabotage: a write that cannot succeed must not yield a receipt.
    impossible = FileWriteAdapter(path=tmp_path / "no-such-dir" / "effect.txt")
    with pytest.raises(OSError):
        impossible.invoke(ToolInvocation(attempt_id="a2", tool_id="write-note", args_digest="d2"))

    # And the file must genuinely not exist, so the raise is the write failing rather than a
    # pre-flight check refusing.
    assert not (tmp_path / "no-such-dir").exists(), (
        "the directory was created, so the raise came from something other than a failed write "
        "and this sabotage proves nothing"
    )

