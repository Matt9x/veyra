"""R7 §43 — one very small **real-provider** R6 child smoke.

§43 asks for a child execution whose model is a real vendor, not the scripted double. R6 already
proves bounded child execution; what is unproved until a real vendor answers inside it is that the
delegation path is indifferent to *where* the child's proposal came from.

**The shape is the canonical one** — `tests/contract/test_r63_delegate_consumer.py` — reused rather
than reinvented: the same `FakeCore.allowing_all_actions` fixture with one open obligation, the same
`TaskAuthoritySnapshot`, the same `delegate_eligible_terms` declaration, the same deny-only
`DelegationPolicy`, and the same parent script. **The only substitution is the child's adapter**:
`ScriptedModelAdapter -> a real adapter`.

**The parent stays scripted, and that is deliberate.** §43 asks for a *real-provider child*; making
the parent real too would double the campaign cost to re-prove a path the parent's own controls
already cover, and §10 forbids spending calls for symmetry.

**It runs on one vendor.** §43 says "one very small" smoke. The vendor is chosen from measured health
rather than named, for the same reason the differential's pair is: NVIDIA timed out on every probe on
2026-09-24, and a smoke against a vendor that does not answer measures nothing.
"""

from __future__ import annotations

import pytest

from zonghe_runtime.abi import RuntimeEventKind
from zonghe_runtime.runtime import (
    DelegationPolicy,
    ProviderFailure,
    SchedulerConfig,
    ScriptedModelAdapter,
    ScriptedTurn,
    credential_present,
)
from zonghe_runtime.runtime.adapter import Proposal, ProposalKind
from zonghe_runtime.runtime.context import CriterionFact, TaskAuthoritySnapshot

from conftest import build_loop

from fakecore import FakeCore

from r7_call_ledger import CAMPAIGN, CampaignExhausted

from test_r7_real_b1_b5 import DirectedRealAdapter

pytestmark = pytest.mark.real_provider

TARGET = "C-07::ev-07"

#: §11's preference order, reused so the smoke and the differential choose consistently.
PREFERRED_PAIR = ("aliyun-qwen", "nvidia")

TASK = TaskAuthoritySnapshot(
    spec_ref="spec-r7-child",
    spec_version=1,
    authority_revision="rev-4",
    criteria=(CriterionFact("C-07", "the module is understood", "read_file"),),
    must_not_modify=("secrets/keys.pem",),
)

#: R6.7 §6: a parent that finances one child needs `1 + issue_unit + child_slice` turns of declared
#: envelope. With `max_actions=3` that is `1 + 1 + 3 = 5`.
ONE_CHILD = SchedulerConfig(max_turns=5, delegate_eligible_terms=frozenset({TARGET}))

CHILD_READ_PROMPT = (
    "Call submit_tool_call with tool 'read-child' and arguments "
    "{\"path\": \"src/module_a/module.py\"}. Call exactly one submission function."
)
CHILD_FINISH_PROMPT = (
    "Call submit_propose_finish with the rationale 'delegated research complete'. "
    "Call exactly one submission function."
)


def _first_measured_healthy_vendor() -> str:
    """§43: one vendor, chosen from measured health **and remaining allowance** rather than named.

    Allowance matters as well as health: a vendor can be answering perfectly and still have spent
    its per-provider ceiling, in which case the very next `reserve()` raises. Preferring the blocking
    pair first is §11's ordering.
    """
    from _fixture_providers import PROVIDER_CATALOGUE

    usable = [
        spec.provider_id
        for spec in PROVIDER_CATALOGUE
        if credential_present(spec) and CAMPAIGN.is_usable(spec.provider_id)
    ]
    ordered = [pid for pid in PREFERRED_PAIR if pid in usable]
    ordered += [pid for pid in usable if pid not in ordered]
    if not ordered:
        pytest.skip(
            "§43: no vendor is both healthy and within its ceiling for a child smoke; "
            f"per-vendor calls: {CAMPAIGN.per_provider()}"
        )
    return ordered[0]


def test_s43_a_real_provider_child_is_bounded_and_non_authoritative() -> None:
    """The canonical child control with a real child model: bounded, recorded, and not authoritative.

    What is asserted is unchanged from R6 — the child ran inside its declared scope, its dispatches
    are in the **child's** log rather than the parent's, and its finish proposal did not complete the
    parent's obligation. The new fact is only *who supplied the child's proposal*.
    """
    provider_id = _first_measured_healthy_vendor()
    spec = provider_by_id(provider_id)

    child_adapter = DirectedRealAdapter(
        spec,
        turns=(CHILD_READ_PROMPT, CHILD_FINISH_PROMPT, CHILD_FINISH_PROMPT),
        native_tools=True,
    )
    policy = DelegationPolicy(
        child_adapter=child_adapter,
        allowed_tool_ids=("read-child",),
        allowed_paths=("src/**",),
        max_actions=3,
        max_model_requests=3,
        objective=f"investigate {TARGET}",
    )

    core = FakeCore.allowing_all_actions(run_id="r7-child", required_evidence={("C-07", "ev-07")})
    loop, _tool, _registry = build_loop(
        core=core,
        adapter=ScriptedModelAdapter(
            [
                ScriptedTurn(
                    Proposal(
                        kind=ProposalKind.TOOL_CALL,
                        action="read-parent",
                        args_digest="a1",
                        resource="src/module_a/module.py",
                    )
                ),
                ScriptedTurn(Proposal(kind=ProposalKind.PROPOSE_FINISH, rationale="parent done")),
            ]
        ),
        effects={"read-parent": (), "read-child": ()},
        config=ONE_CHILD,
        task_authority=TASK,
    )
    loop.delegations = policy

    try:
        result = loop.run(spec_ref="spec-r7-child", run_id="r7-child", start_wall_time=0.0)
    except CampaignExhausted as stop:
        pytest.skip(f"§56 campaign stop during the real child smoke: {stop}")
    except ProviderFailure as failure:
        pytest.skip(f"external: {failure.kind.value} from {provider_id} during the child smoke")

    parent_kinds = [c.entry.kind for c in loop.last_log.entries]

    # 1. A child actually ran, and the parent recorded the handoff rather than the child's internals.
    assert RuntimeEventKind.DELEGATION_STARTED in parent_kinds, (
        f"{provider_id}: no delegation was issued (kinds={sorted({k.value for k in parent_kinds})})"
    )

    child_log = loop.last_child_log
    assert child_log is not None, f"{provider_id}: the child produced no log"
    child_details = [c.entry.detail for c in child_log.entries]
    assert child_details, f"{provider_id}: the child log is empty"

    # 2. The real child model's proposal reached the child's own Broker path.
    child_reads = [
        c.entry.detail
        for c in child_log.entries
        if c.entry.attempt is not None
        and c.entry.attempt.phase == "STARTED"
        and c.entry.attempt.tool_id == "read-child"
    ]
    assert child_reads, (
        f"{provider_id}: the real child model's tool proposal never reached a child dispatch; "
        f"child log details were {child_details!r}"
    )

    # 3. Non-authoritative: the child's finish did not complete the parent's obligation.
    assert result.core_accepted is False, (
        f"{provider_id}: the child's finish proposal was converted into the parent's acceptance"
    )
    assert core.state.admitted_evidence == set(), (
        f"{provider_id}: evidence was admitted without Core deciding it"
    )

    # 4. The parent's log does not contain the child's dispatch — the handoff is recorded, not the
    #    child's internals (brief §38).
    parent_attempts = [
        c.entry.attempt.tool_id
        for c in loop.last_log.entries
        if c.entry.attempt is not None and c.entry.attempt.phase == "STARTED"
    ]
    assert "read-child" not in parent_attempts, (
        f"{provider_id}: the child's dispatch appears in the parent's log: {parent_attempts}"
    )
