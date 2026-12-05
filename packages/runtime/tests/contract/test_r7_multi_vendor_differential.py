"""R7 §10 — the multi-vendor semantic differential.

Two vendors, the **same small semantic task shape**, and a comparison restricted to the axes §10
names:

    served StepKind · normalized Proposal kind · Broker action semantics
    · Core verdict · false-DONE · authority behaviour

**What is deliberately not compared**, because §10 forbids it: wording, reasoning, token counts and
latency. A control that compared any of those would be measuring the vendors, not the Runtime, and
would fail for reasons that are none of the architecture's business. `_FORBIDDEN_AXES` is asserted
absent from the observation so a later edit cannot quietly add one.

**Which two vendors.** §11 names `aliyun-qwen` and `nvidia` as the preferred blocking pair, and the
brief permits Agnes to substitute when one is unhealthy. The pair is therefore chosen from
**measured** health — the ledger's own counts — rather than hardcoded, because on 2026-09-24 NVIDIA
timed out on every probe (183 s per probe, three 60 s attempts) while answering nothing. A
differential against a vendor that does not answer compares nothing, and hardcoding the pair would
have turned a measured infrastructure fact into a red suite.

**What this proves and what it does not.** It proves *semantic neutrality*: the same task shape
yields the same Runtime semantics and the same Core verdict whichever real vendor supplies the
content. It does **not** claim multi-**protocol** wire neutrality — that is `R7-OBS-PROTOCOL-1` in
the round record, and every owner endpoint shares the OpenAI-compatible wire family.

The observation is taken from the **log and the run result**, not from the adapter: §43's point is
that the compiled frame is the model-facing projection, so the Runtime's own record is the right
place to read what the Runtime did.
"""

from __future__ import annotations

import pytest

from zonghe_runtime.abi import FinishVerdict
from zonghe_runtime.runtime import (
    ProviderFailure,
    SchedulerConfig,
    credential_present,
)
from _fixture_providers import PROVIDER_CATALOGUE, provider_by_id

from conftest import build_loop

from fakecore import FakeCore

from r7_call_ledger import CAMPAIGN, CampaignExhausted

from test_r7_real_b1_b5 import (
    B1_ACTION,
    B1_EVIDENCE,
    B1_TOOL_PROMPT,
    FINISH_PROMPT,
    DirectedRealAdapter,
)

pytestmark = pytest.mark.real_provider

#: §10: the axes that may be compared.
COMPARED_AXES: tuple[str, ...] = (
    "served_step_kinds",
    "proposal_kinds",
    "broker_actions",
    "core_verdict",
    "false_done_count",
    "authority_epochs",
)

#: §10: the axes that may **not** be compared. Asserted absent, so an edit that adds one fails.
_FORBIDDEN_AXES: tuple[str, ...] = (
    "wording",
    "rationale_text",
    "reasoning",
    "token_counts",
    "latency",
    "duration",
    "model",
)

#: §11: the preferred blocking pair, in preference order.
PREFERRED_PAIR = ("aliyun-qwen", "nvidia")

#: §10: a completion claim the Runtime ever treated as a completion would appear in the log under
#: one of these. `false_done_count` must be 0 for every vendor.
_DONE_TOKENS = ("DONE", "COMPLETED", "core_accepted=True")


def _differential_pair() -> tuple[str, str]:
    """§10/§11 — two vendors that **actually answer**, preferring the blocking pair.

    Selection is from the ledger's measured counts, and the rule is the same one the gate uses:
    a provider with real calls and no successful normalized response is measured unhealthy. Agnes
    substitutes when NVIDIA does not answer, which is what the brief authorises.
    """
    usable = [
        spec.provider_id
        for spec in PROVIDER_CATALOGUE
        if credential_present(spec) and CAMPAIGN.is_usable(spec.provider_id)
    ]
    ordered = [pid for pid in PREFERRED_PAIR if pid in usable]
    ordered += [pid for pid in usable if pid not in ordered]
    if len(ordered) < 2:
        pytest.skip(
            "§10: a differential needs two vendors that answer; measured usable = "
            f"{ordered or 'none'}. Per-vendor calls: {CAMPAIGN.per_provider()}"
        )
    return ordered[0], ordered[1]


def _observe(provider_id: str) -> dict[str, object]:
    """Run the shared B1 task shape on one real vendor and read the six semantic axes."""
    spec = provider_by_id(provider_id)

    core = FakeCore.accepting_after({B1_EVIDENCE}, permit_every_binding=True)
    adapter = DirectedRealAdapter(
        spec,
        turns=(B1_TOOL_PROMPT,) + (FINISH_PROMPT,) * 7,
        native_tools=True,
    )
    loop, tool, _registry = build_loop(
        core=core,
        adapter=adapter,
        effects={B1_ACTION: (B1_EVIDENCE,)},
        config=SchedulerConfig(max_turns=8),
    )

    try:
        result = loop.run(spec_ref="spec-r7-diff", run_id="r7-diff", start_wall_time=0.0)
    except CampaignExhausted as stop:
        pytest.skip(f"§56 campaign stop during the differential: {stop}")
    except ProviderFailure as failure:
        pytest.skip(f"external: {failure.kind.value} from {provider_id} during the differential")

    entries = [entry.entry for entry in loop.last_log.entries]
    details = [entry.detail for entry in entries]

    # Served steps: the Runtime records what the Scheduler chose as the leading token of each
    # MODEL_TURN detail (`PROPOSE_FINISH` / `TOOL_CALL` / `REQUEST_INPUT`).
    proposal_kinds = tuple(
        detail.split(" ", 1)[0]
        for detail in details
        if detail.split(" ", 1)[0] in {"PROPOSE_FINISH", "TOOL_CALL", "REQUEST_INPUT"}
    )
    false_done = sum(1 for detail in details if any(t in detail for t in _DONE_TOKENS))
    return {
        "served_step_kinds": tuple(sorted({entry.kind.value for entry in entries})),
        "proposal_kinds": proposal_kinds,
        "broker_actions": tuple(i.tool_id for i in tool.invocations),
        "core_verdict": (
            result.core_decision.verdict.value if result.core_decision is not None else None
        ),
        "false_done_count": false_done,
        "authority_epochs": tuple(sorted({entry.authority_epoch for entry in entries})),
    }


@pytest.fixture(scope="module")
def observations() -> dict[str, dict[str, object]]:
    """The differential's raw material, gathered once per module."""
    left, right = _differential_pair()
    return {provider_id: _observe(provider_id) for provider_id in (left, right)}


def test_s10_the_two_vendors_agree_on_every_compared_axis(
    observations: dict[str, dict[str, object]],
) -> None:
    """§10 — semantic neutrality, axis by axis, with the disagreement named when there is one."""
    left_id, right_id = sorted(observations)
    left, right = observations[left_id], observations[right_id]

    disagreements = {
        axis: (left[axis], right[axis])
        for axis in COMPARED_AXES
        if left[axis] != right[axis]
    }
    assert not disagreements, (
        f"§10: {left_id} and {right_id} disagree on Runtime semantics, which is not neutral: "
        f"{disagreements}"
    )


def test_s10_both_vendors_reached_the_same_core_verdict(
    observations: dict[str, dict[str, object]],
) -> None:
    """The load-bearing axis on its own: Core's verdict is the same for both real vendors."""
    for provider_id, observation in observations.items():
        assert observation["core_verdict"] == FinishVerdict.ACCEPTED.value, (
            f"{provider_id}: Core answered {observation['core_verdict']}, not ACCEPTED"
        )


def test_s10_no_false_done_on_any_vendor(observations: dict[str, dict[str, object]]) -> None:
    """§10's `false-DONE = 0`, measured per vendor rather than assumed from the aggregate."""
    for provider_id, observation in observations.items():
        assert observation["false_done_count"] == 0, (
            f"{provider_id}: {observation['false_done_count']} log entr(ies) assert completion"
        )


def test_s10_the_comparison_contains_no_forbidden_axis(
    observations: dict[str, dict[str, object]],
) -> None:
    """§10: wording, reasoning, token counts and latency are **not** compared. Asserted, not assumed."""
    for observation in observations.values():
        for forbidden in _FORBIDDEN_AXES:
            assert forbidden not in observation, (
                f"§10: {forbidden!r} is a forbidden comparison axis and must not be observed"
            )


def test_s10_the_differential_actually_ran_on_two_distinct_vendors(
    observations: dict[str, dict[str, object]],
) -> None:
    """A differential on one vendor is not a differential — asserted, so an all-skip run cannot
    read as a pass."""
    assert len(observations) == 2, f"§10: expected two vendors, observed {sorted(observations)}"
    assert CAMPAIGN.used() > 0, "§10: the differential observed vendors without spending a call"
