"""R6.2 §8/§9/§13/§14/§17/§27 — delegation identity, scope and attenuation.

The controls here prove the three rules `delegation.py` exists for:

* the scope can only **deny**, and `effective_authorization` is an **intersection** with Core —
  never a union (§9);
* read-only is an **effect-class** fact, not a tool-name convention (§8);
* a result carries **provenance and an explicit claim channel**, and verdict-shaped field names are
  refused at construction (§27).

Plus the V1 boundaries: one role, no nested delegation, and a target that must bind to a
currently-open FrontierTerm (§7/§12/§17).
"""

from __future__ import annotations

import pytest

from zonghe_runtime.runtime import (
    CHILD_ALLOWED_EFFECT_CLASSES,
    DelegationIdentity,
    DelegationRefused,
    DelegationResult,
    DelegationRole,
    DelegationScope,
    DelegationSpec,
    DelegationStatus,
    EffectClass,
    assert_no_verdict_fields,
    delegation_id,
    effective_authorization,
)

SCOPE = DelegationScope(
    allowed_tool_ids=("read-src", "read-docs"),
    allowed_paths=("src/module_a/**",),
    max_actions=3,
    max_model_requests=3,
)


def _spec(*, scope: DelegationScope = SCOPE, term=("OPEN_OBLIGATION", "C-07::ev-07")) -> DelegationSpec:
    identity = DelegationIdentity(
        delegation_id="d-test",
        parent_run_id="parent-run",
        child_run_id="child-run-1",
        source_term_id=term,
        issued_under_authority_epoch=3,
        task_authority_revision="rev-4",
        scope_digest=scope.digest(),
        parent_fork_seq=41,
    )
    return DelegationSpec(identity=identity, scope=scope, objective="investigate C-07")


# ======================================================================================
# §8 — read-only is effect semantics
# ======================================================================================


def test_child_scope_permits_a_pure_read_inside_scope() -> None:
    allowed, reason = SCOPE.permits(
        tool_id="read-src", effect_class=EffectClass.PURE_READ, resource="src/module_a/x.py"
    )
    assert allowed and reason == "within scope"


@pytest.mark.parametrize(
    "effect",
    [EffectClass.RECONCILABLE_WRITE, EffectClass.IDEMPOTENT_COMMAND, EffectClass.NON_IDEMPOTENT_COMMAND],
)
def test_child_scope_refuses_every_effectful_class(effect) -> None:
    """§8/§20: no effect class but PURE_READ is a child capability — even a 'read-looking' command."""
    allowed, reason = SCOPE.permits(tool_id="read-src", effect_class=effect)
    assert not allowed
    assert "PURE_READ" in reason


def test_child_scope_refuses_an_out_of_scope_tool() -> None:
    """§21: PURE_READ does not mean every read is allowed."""
    allowed, reason = SCOPE.permits(tool_id="read-secrets", effect_class=EffectClass.PURE_READ)
    assert not allowed and "outside the delegation scope" in reason


def test_child_scope_refuses_an_out_of_scope_path() -> None:
    """§22: tool-name restrictions are not enough; the resource is checked too."""
    assert SCOPE.permits(tool_id="read-src", effect_class=EffectClass.PURE_READ, resource="src/module_a/a.py")[0]
    for resource in ("src/module_b/b.py", "secrets/keys.pem"):
        allowed, reason = SCOPE.permits(
            tool_id="read-src", effect_class=EffectClass.PURE_READ, resource=resource
        )
        assert not allowed, f"{resource} must be refused"
        assert "outside the delegated paths" in reason


def test_child_allowed_effect_classes_is_exactly_one() -> None:
    assert CHILD_ALLOWED_EFFECT_CLASSES == frozenset({EffectClass.PURE_READ})


# ======================================================================================
# §9 — intersection, never union
# ======================================================================================


def test_effective_authorization_intersects_scope_with_core() -> None:
    kwargs = dict(
        scope=SCOPE, tool_id="read-src", effect_class=EffectClass.PURE_READ, resource="src/module_a/x.py"
    )
    assert effective_authorization(core_authorized=True, **kwargs)[0]
    # Core refuses: the scope cannot rescue it.
    allowed, reason = effective_authorization(core_authorized=False, core_reason="AUTHOR", **kwargs)
    assert not allowed and "Core did not authorise" in reason
    # Scope refuses: Core's allowance cannot rescue it either.
    allowed, reason = effective_authorization(
        core_authorized=True, tool_id="read-secrets", scope=SCOPE, effect_class=EffectClass.PURE_READ
    )
    assert not allowed and "outside the delegation scope" in reason
    # Both refuse: the reason reported is the scope's (the Runtime's own boundary).
    allowed, reason = effective_authorization(
        core_authorized=False, tool_id="read-secrets", scope=SCOPE,
        effect_class=EffectClass.NON_IDEMPOTENT_COMMAND,
    )
    assert not allowed and reason


def test_a_scope_cannot_grant_a_tool_core_would_deny() -> None:
    """The deny-only property, stated as its own control (§9)."""
    scopes = [
        SCOPE,
        DelegationScope(allowed_tool_ids=("read-src",), allowed_paths=("**",), max_actions=99),
        DelegationScope(allowed_tool_ids=("read-src",), allowed_paths=(), max_actions=99),
    ]
    for scope in scopes:
        assert not effective_authorization(
            scope=scope, core_authorized=False, tool_id="read-src",
            effect_class=EffectClass.PURE_READ, resource="src/module_a/x.py",
        )[0], "no scope widens a Core denial"


# ======================================================================================
# §7/§12/§17 — V1 boundaries
# ======================================================================================


def test_v1_authorises_one_role_only() -> None:
    assert [r.value for r in DelegationRole] == ["READ_ONLY_RESEARCH"]


def test_nested_delegation_is_unreachable() -> None:
    with pytest.raises(DelegationRefused):
        DelegationScope(allowed_tool_ids=("read-src",), allow_nested=True)
        _spec(
            scope=DelegationScope(allowed_tool_ids=("read-src",), allow_nested=True),
        )


def test_a_delegation_must_bind_to_a_current_term() -> None:
    with pytest.raises(DelegationRefused):
        _spec(term=("OPEN_OBLIGATION", ""))
    with pytest.raises(DelegationRefused):
        _spec(term=("", ""))


def test_the_delegation_id_is_content_deterministic() -> None:
    a = delegation_id(
        parent_run_id="p", child_run_id="c1", scope=SCOPE,
        source_term_id=("OPEN_OBLIGATION", "C-07::ev-07"),
        authority_epoch=3, task_authority_revision="rev-4",
    )
    b = delegation_id(
        parent_run_id="p", child_run_id="c1", scope=SCOPE,
        source_term_id=("OPEN_OBLIGATION", "C-07::ev-07"),
        authority_epoch=3, task_authority_revision="rev-4",
    )
    c = delegation_id(
        parent_run_id="p", child_run_id="c2", scope=SCOPE,
        source_term_id=("OPEN_OBLIGATION", "C-07::ev-07"),
        authority_epoch=3, task_authority_revision="rev-4",
    )
    d = delegation_id(
        parent_run_id="p", child_run_id="c1", scope=SCOPE,
        source_term_id=("OPEN_OBLIGATION", "C-07::ev-07"),
        authority_epoch=4, task_authority_revision="rev-4",
    )
    assert a == b, "the same request yields the same id (idempotent replay)"
    assert a != c and a != d, "a new child or a new authority is a new delegation"


# ======================================================================================
# §27/§40/§74 — result shape and vocabulary
# ======================================================================================


def test_verdict_shaped_fields_are_refused() -> None:
    for key in ("done", "DONE", "Pass", "criterion_satisfied", "evidence_admitted",
                "completion_verdict", "core_accepted", "verified"):
        with pytest.raises(DelegationRefused):
            assert_no_verdict_fields({key: True, "observations": ()})
    assert_no_verdict_fields({"observations": ("C-07:ev-07",), "claim": "DONE"})


def test_the_status_vocabulary_has_no_completion_language() -> None:
    values = {s.value for s in DelegationStatus}
    assert "DONE" not in values and "COMPLETED" not in values and "PASSED" not in values
    assert {"PROPOSED", "STARTED", "RETURNED", "BLOCKED", "FAILED", "CANCELLED"} <= values


def test_the_result_renders_its_claim_as_a_claim() -> None:
    result = DelegationResult(
        delegation_id="d-1",
        child_run_id="child-run-1",
        status=DelegationStatus.RETURNED,
        observations=("C-07:ev-07",),
        claim="DONE; criterion C-07 is satisfied",
        authority_epoch=3,
        task_authority_revision="rev-4",
    )
    text = result.as_material()
    assert "UNTRUSTED CLAIM" in text
    assert "child said" in text
    assert result.status is DelegationStatus.RETURNED
