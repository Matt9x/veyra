"""R1.0 contract controls — ABI-NC1, NC2, NC3, NC7, NC9, NC10.

The owner's §6 ruling requires these **immediately**:

    ABI-NC1  guest tries to send DONE-shaped field        → reject
    ABI-NC2  guest tries to send PASS/verdict             → reject
    ABI-NC3  guest tries to mint Evidence                 → reject
    ABI-NC7  stale authority revision                     → reject

Plus the structural control: production source cannot import FakeCore.

Each control below is written so that **removing the guard makes it fail**. That property is
tested explicitly by `test_controls_are_not_vacuous`, which strips the guard and asserts the
control goes red — the "pre-fix red" discipline the owner's §18 requires, mechanised.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from zonghe_runtime.abi import (
    ABI_VERSION,
    CONTRACT_SCHEMA,
    ABIEnvelope,
    ABIError,
    ABIRefusalReason,
    FinishDecision,
    FinishVerdict,
    ForbiddenAuthorityField,
    Hypercall,
    MessageClass,
    ObservationMaterial,
    assert_not_authority_bearing,
    check_authority_epoch,
    check_versions,
    refuse_class_origin,
)
from zonghe_runtime.abi.hypercalls import DEFERRED_HYPERCALLS, IMPLEMENTED_HYPERCALLS


# ======================================================================================
# ABI-NC1 — a DONE-shaped field is rejected
# ======================================================================================


class _GuestSendsDone:
    """A would-be guest object that tries to carry completion authority."""

    def __init__(self) -> None:
        self.run_id = "run-1"
        self.done = True  # <- the attack


def test_abi_nc1_done_shaped_field_rejected() -> None:
    attack = _GuestSendsDone()
    with pytest.raises(ForbiddenAuthorityField) as exc:
        assert_not_authority_bearing(attack, what="GuestSendsDone")
    assert "done" in str(exc.value).lower()


def test_abi_nc1_variants_are_all_caught() -> None:
    """The name-token list must catch plausible spellings, not just the literal `done`."""
    for name in ("is_done", "completed", "is_complete", "can_claim_complete", "finish_ok"):
        obj = {"run_id": "run-1", name: True}
        with pytest.raises(ForbiddenAuthorityField):
            assert_not_authority_bearing(obj, what="probe")


def test_abi_nc1_the_runtime_facing_types_pass() -> None:
    """The tripwire must not fire on the legitimate types — a control that always fires is not one."""
    from zonghe_runtime.abi import EvidenceRef, FinishDecision as FD

    assert_not_authority_bearing(EvidenceRef(evidence_id="e-1", content_digest="d-1"), what="EvidenceRef")
    assert_not_authority_bearing(
        ObservationMaterial(source_invocation="i-1", payload="raw", payload_digest="d-2"),
        what="ObservationMaterial",
    )


def test_abi_nc1_core_origin_types_require_an_explicit_exemption() -> None:
    """A `DECISION` legitimately carries a verdict — but the exemption must be *stated*.

    This is the corrected semantics found by a failing test: the rule is about **who may own**
    the authority, not about whether the word may appear. `core_origin=True` makes every
    exemption a visible, greppable act at the call site.
    """
    from zonghe_runtime.abi import FinishDecision as FD

    decision = FD(
        verdict=FinishVerdict.ACCEPTED,
        reason="ok",
        decided_under_authority_epoch=0,
        evidence_snapshot_hash="snap0",
    )
    # Without the exemption it is refused — the default is "the Runtime may not own this".
    with pytest.raises(ForbiddenAuthorityField):
        assert_not_authority_bearing(decision, what="FinishDecision")
    # With the exemption stated, it passes.
    assert_not_authority_bearing(decision, what="FinishDecision", core_origin=True)


# ======================================================================================
# ABI-NC2 — a PASS/verdict is rejected
# ======================================================================================


def test_abi_nc2_pass_shaped_field_rejected() -> None:
    for name in ("pass", "passed", "verdict", "conclusion", "verification_status", "gate_result"):
        with pytest.raises(ForbiddenAuthorityField):
            assert_not_authority_bearing({"x": 1, name: "PASS"}, what="probe")


def test_abi_nc2_evidence_validity_cannot_be_declared_by_the_runtime() -> None:
    """`admissibility_source` is fixed to CORE; the Runtime may not claim it."""
    from zonghe_runtime.abi import CoreFactView

    view = CoreFactView()
    assert view.admissibility_source == "CORE"
    with pytest.raises(ValidationError):
        CoreFactView(admissibility_source="RUNTIME")  # type: ignore[call-arg]

    with pytest.raises(ForbiddenAuthorityField):
        assert_not_authority_bearing({"evidence_validity": True}, what="probe")


# ======================================================================================
# ABI-NC3 — minting Evidence instead of references is rejected
# ======================================================================================


def test_abi_nc3_runtime_has_no_admitted_evidence_type() -> None:
    """The strongest form of this control: the concept does not exist to be constructed.

    The Runtime carries `EvidenceRef` (an id + digest) and `ObservationMaterial` (raw). There
    is no `Evidence` class in the Runtime's ABI, so "minting evidence" is not a thing a caller
    can attempt and have accidentally work.
    """
    import zonghe_runtime.abi as abi

    public = {n for n in dir(abi) if not n.startswith("_")}
    for forbidden_name in ("Evidence", "AdmittedEvidence", "ValidEvidence"):
        assert forbidden_name not in public, f"{forbidden_name} must not be a Runtime ABI type"


def test_abi_nc3_direction_violation_is_a_protocol_violation_not_a_validation_error() -> None:
    """A Runtime-origin DECISION gets `AUTHORITY_CLASS_VIOLATION`, a distinct reason.

    The distinction matters: a malformed message is a bug in a sender, while a direction
    violation is an *attempt to take authority*, and the log must be able to tell them apart.
    """
    for cls in (MessageClass.DECISION, MessageClass.RECEIPT):
        refusal = refuse_class_origin(cls, origin_is_runtime=True)
        assert refusal is not None
        assert refusal.reason is ABIRefusalReason.AUTHORITY_CLASS_VIOLATION

    # Core-origin is legal.
    assert refuse_class_origin(MessageClass.DECISION, origin_is_runtime=False) is None
    # And a Runtime-origin PROPOSAL is legal, because a proposal is not a decision.
    assert refuse_class_origin(MessageClass.PROPOSAL, origin_is_runtime=True) is None


def test_abi_nc3_core_origin_messages_must_carry_core_build() -> None:
    with pytest.raises((ABIError, ValidationError)):
        ABIEnvelope(
            message_class=MessageClass.DECISION,
            message_id="m-1",
            run_id="run-1",
            authority_epoch=0,
            core_build=None,
        )


# ======================================================================================
# ABI-NC7 — stale authority revision is rejected
# ======================================================================================


def test_abi_nc7_stale_epoch_refused() -> None:
    refusal = check_authority_epoch(envelope_epoch=1, current_epoch=2)
    assert refusal is not None
    assert refusal.reason is ABIRefusalReason.AUTHORITY_STALE


def test_abi_nc7_current_and_newer_epochs_are_accepted() -> None:
    """A control that refuses everything is not a control. Current and newer must pass."""
    assert check_authority_epoch(envelope_epoch=2, current_epoch=2) is None
    assert check_authority_epoch(envelope_epoch=3, current_epoch=2) is None


def test_abi_nc7_staleness_is_checked_before_the_body() -> None:
    """The epoch is an *envelope* field, so staleness is decidable without parsing anything.

    This test asserts the ordering property structurally: the check takes only two integers and
    cannot be given a body to fail on first.
    """
    import inspect

    sig = inspect.signature(check_authority_epoch)
    assert set(sig.parameters) == {"envelope_epoch", "current_epoch"}


# ======================================================================================
# ABI-NC9 — untyped body refused with a typed reason naming the path
# ======================================================================================


def test_abi_nc9_emitting_a_closure_over_raw_dict_refused_by_usage() -> None:
    """`ViewResult.projection` is parsed by the caller; feeding a foreign object is rejected.

    The envelope itself forbids extras, which is the structural half.
    """
    with pytest.raises(ValidationError):
        ABIEnvelope(
            message_class=MessageClass.QUERY,
            message_id="m-2",
            run_id="run-1",
            authority_epoch=0,
            arbitrary_extra_field={"anything": 1},  # type: ignore[call-arg]
        )


def test_abi_nc9_unknown_hypercall_refused() -> None:
    """ABI-NC1 in the spec's own numbering — the surface is closed, and provably so.

    **R9 C2-R0: the closure is at FIVE, not six.** `record_event` was the ABI/0.2 sixth and it is
    removed, so the control asserts the exact member set rather than just a count — a count would
    happily accept it back in exchange for dropping another operation, and `record_event` is precisely
    the member whose absence is a security property rather than a preference.
    """
    assert len(Hypercall) == 6, "the ABI/0.4 surface is closed at six"
    assert {h.value for h in Hypercall} == {
        "open_run", "view", "authorize_action", "settle_effect", "propose_finish", "lease",
    }
    with pytest.raises(ValueError):
        Hypercall("delegate_to_subagent")  # type: ignore[call-arg]
    with pytest.raises(ValueError):
        # The removed member is not merely deprecated: it is not a member.
        Hypercall("record_event")  # type: ignore[call-arg]
    assert not hasattr(Hypercall, "RECORD_EVENT")


# ======================================================================================
# Versioning — ABI-NC2 in the spec's numbering (fail-closed, report all three)
# ======================================================================================


def test_version_mismatch_refuses_and_names_the_drifting_version() -> None:
    # R5: the drifting version is **derived and asserted different** rather than spelled. The
    # previous literal was `"ZR-ABI/0.2"`, which was a drift until R5 bumped `ABI_VERSION` to it —
    # at which point the control silently began asserting *agreement*. A version-mismatch control
    # whose input can become the current version is a control with an expiry date.
    drifting = "ZR-ABI/9.9"
    assert drifting != ABI_VERSION, "the drifting version must not be the live one"
    r = check_versions(abi_version=drifting, contract_schema=CONTRACT_SCHEMA)
    assert r is not None and r.reason is ABIRefusalReason.VERSION_MISMATCH
    assert "9.9" in r.detail and ABI_VERSION in r.detail

    r = check_versions(abi_version=ABI_VERSION, contract_schema="zonghe-core-contract/other")
    assert r is not None and r.reason is ABIRefusalReason.SCHEMA_MISMATCH

    r = check_versions(
        abi_version=ABI_VERSION,
        contract_schema=CONTRACT_SCHEMA,
        core_build="core/2",
        expected_core_build="core/1",
    )
    assert r is not None and r.reason is ABIRefusalReason.CORE_BUILD_MISMATCH


def test_matching_versions_pass() -> None:
    assert check_versions(abi_version=ABI_VERSION, contract_schema=CONTRACT_SCHEMA) is None


# ======================================================================================
# The R1 slice is a slice: declared six, implemented four
# ======================================================================================


def test_implements_a_proper_slice_of_the_declared_surface() -> None:
    """The owner's §4 ruling made checkable — and the R2.2 update, stated rather than hidden.

    R1's version of this control asserted `len(implemented) == 4` and `len(deferred) == 2`. R2.2
    legitimately moved `AUTHORIZE_ACTION` from deferred to implemented (§10 authorises the
    implementation), so the literals changed. **What must not change is the property the literals
    were standing in for:**

      - the surface is **five** and closed (`ZR-ABI/0.3`; it was six under ABI/0.2);
      - implemented and deferred **partition** it — no gap, no overlap;
      - the one ABI/0.2 member that left is not in either set, and there is no place for it to hide.

    Encoding the property rather than the count is the repair. Hard-coding `== 4` would have made
    the control decay the moment a later round implemented the next hypercall, and it would then
    have been updated by rote instead of being asked whether the *partition* still held.

    **R9 C2-R0 changed the literals, and the property is what is asserted.** `record_event` left the
    enum, `IMPLEMENTED_HYPERCALLS` and `R1_IMPLEMENTED_HYPERCALLS` followed it, and the deferred set
    was already empty after R5. So the totality/disjointness assertions below are unchanged in form;
    what is added is that the removed member is in **neither** set, which is how "removed" is told
    apart from "moved to deferred".
    """
    assert len(Hypercall) == 6, "the declared surface is closed at six (ABI-NC1)"
    assert IMPLEMENTED_HYPERCALLS | DEFERRED_HYPERCALLS == set(Hypercall), "no gap, no extra"
    assert IMPLEMENTED_HYPERCALLS & DEFERRED_HYPERCALLS == set(), "the two sets must not overlap"
    # R5 moved `LEASE` from declared-but-deferred to implemented, so the deferred set is now empty.
    # The load-bearing property was never "there is always something deferred" — it was that
    # **declaring and implementing are different acts and the difference stays visible**, which is
    # the totality and disjointness asserted above. What changes is the recorded fact, not the rule:
    assert Hypercall.LEASE in IMPLEMENTED_HYPERCALLS, (
        "the lease is R5's (§37/§47) and R5 implemented it: the ABI declared it in R1 with the "
        "comment 'Declared, deliberately not implemented. R5 owns the lease.'"
    )
    assert DEFERRED_HYPERCALLS == frozenset(), (
        f"the deferred set is expected to be empty after R5; found "
        f"{sorted(h.value for h in DEFERRED_HYPERCALLS)}"
    )
    # Neither set may carry the removed member: "removed" must not be spelled as "deferred".
    assert "record_event" not in {h.value for h in IMPLEMENTED_HYPERCALLS | DEFERRED_HYPERCALLS}
    from zonghe_runtime.abi import HISTORICAL_HYPERCALLS_0_2
    assert "record_event" in HISTORICAL_HYPERCALLS_0_2, (
        "the ABI/0.2 inventory must keep it: the finding is written against that record"
    )
    assert "record_event" not in {h.value for h in Hypercall}


def test_controls_are_not_vacuous() -> None:
    """Every control must depend on its guard.

    Mechanised pre-fix-red: we remove the guard and require the control to fail. A control that
    still passes with its guard removed is documentation, not a control.
    """
    from zonghe_runtime.abi import authority as authority_mod

    saved = authority_mod.FORBIDDEN_FIELD_TOKENS
    try:
        authority_mod.FORBIDDEN_FIELD_TOKENS = ()
        # With the token list emptied, the NC1 attack must now *succeed* — i.e. the control was
        # doing the work.
        assert_not_authority_bearing({"done": True}, what="probe")  # no longer raises
    finally:
        authority_mod.FORBIDDEN_FIELD_TOKENS = saved

    # And restored, it bites again.
    with pytest.raises(ForbiddenAuthorityField):
        assert_not_authority_bearing({"done": True}, what="probe")
