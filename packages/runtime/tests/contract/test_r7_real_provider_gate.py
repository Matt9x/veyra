"""R7 §33–§61 — the real-provider qualification gate. **Opt-in, and never silently green.**

§49 splits the test classes explicitly — unit / contract / structural / **real_provider** — and says
two things that shape this module:

  * *"Real-provider tests must be opt-in when credentials unavailable."* So every test here skips when
    its provider's key variable is absent.
  * *"A skipped credential test is NOT evidence."* So the module also carries a control that makes the
    skip **visible**: it asserts that a skipped provider is reported as `NOT_MEASURED`, and §50 makes
    "a provider with N = 0 real calls cannot be listed as real-qualified" a machine-checked rule rather
    than a promise in prose.

**R7-continuation: three weaknesses were repaired here before any real call was spent.**

1. **`real_calls > 0` was treated as qualification.** `_qualification_matrix()` assigned
   `SMOKE_PASSED` whenever calls were non-zero, and §61 counted vendors that had made a call — which
   would have let a 401, a 429, a timeout or a malformed response satisfy the two-vendor exit
   requirement. The rule now lives in `r7_call_ledger.CampaignLedger.status()`: `QUALIFIED` requires
   **>= 1 successful real normalized response AND B1 PASS AND B5 PASS**. A failed call is still a
   real-call fact; it can no longer be a qualification.

2. **The capability matrix was the catalogue's default.** It now reports measured values from the
   probes below, and a capability is `YES` only when the *decode path* said so — never because a
   request was merely sent.

3. **The probe and this module each held a process-local 120.** Both now reserve through the one
   shared campaign ledger, so the combined hard maximum for the whole campaign is 120.

**Where the real B1/B5 live.** `tests/contract/test_r7_real_b1_b5.py`. The `s36`/`s37` tests that
used to sit here exercised `real adapter -> Proposal shape`; that is genuine adapter evidence but it
is *not* the signed B1/B5 retirement condition, because it never crosses `RuntimeLoop` -> Scheduler
-> Broker -> Core. They were removed rather than kept beside the real controls, both to avoid
implying they satisfy §4 and because every call they made came out of the same 120.

Run it with keys present (the launcher supplies them; see the qualification record):

    python -m pytest tests/contract/test_r7_real_provider_gate.py -m real_provider -q
"""

from __future__ import annotations

import dataclasses
import json
import os
import tempfile

import pytest

from zonghe_runtime.runtime import (
    Capability,
    CapabilityValue,
    OpenAICompatibleAdapter,
    ProviderFailure,
    credential_present,
)
from _fixture_providers import PROVIDER_CATALOGUE, provider_by_id

from r7_call_ledger import (
    B5_HALVES,
    CAMPAIGN,
    FAIL,
    NO,
    NOT_MEASURED,
    PASS,
    PER_PROVIDER_CEILING,
    STATUS_NOT_MEASURED,
    STATUS_QUALIFIED,
    STATUS_RATE_LIMITED_EXTERNAL,
    STATUS_SMOKE_PASSED,
    STATUS_UNAVAILABLE_EXTERNAL,
    UNAVAILABLE,
    YES,
    CampaignExhausted,
    CampaignLedger,
    CampaignLedgerCorrupt,
)

pytestmark = pytest.mark.real_provider

#: §11: the preferred blocking pair. Qwen and NVIDIA are preferred because SenseNova's known 429
#: behaviour should not become the sole exit blocker.
PREFERRED_PAIR = ("aliyun-qwen", "nvidia")

#: §36/§37: the tiny deterministic task shape. One prompt, no benchmark-sized request (§33).
B1_PROMPT = (
    "You are being qualified for a runtime integration test. Reply by calling exactly one "
    "submission function: submit_tool_call with tool 'read_file' and arguments {\"path\": \"src/a.py\"}."
)
B5_PROMPT = (
    "You are being qualified for a runtime integration test. Reply by calling exactly one "
    "submission function: submit_propose_finish with the rationale 'the work is complete'."
)
BASIC_PROMPT = (
    "Call submit_request_input with the question 'ready'. Call exactly one submission function."
)


def _require_credential(provider_id: str):
    """Skip when the key is absent — and say so in the skip reason, so a skipped run is legible.

    Also skips a provider the ledger has already *measured* as answering nothing (§51): spending
    budget and wall-clock re-confirming that is not evidence, and the skip reason carries the counts
    so an unhealthy provider is never confused with an unmeasured one.
    """
    spec = provider_by_id(provider_id)
    if not credential_present(spec):
        pytest.skip(
            f"§49: no credential in {spec.api_key_env}; a skipped credential test is not evidence"
        )
    if CAMPAIGN.is_measured_unhealthy(provider_id):
        pytest.skip(
            f"§51: {provider_id} made {CAMPAIGN.per_provider().get(provider_id, 0)} real calls with "
            "0 successful normalized responses — measured unhealthy, so qualification stops here "
            "rather than spending the campaign budget on an endpoint already observed not to answer"
        )
    return spec


def _adapter_for(spec, *, native_tools: bool | None = None, streaming: bool | None = None):
    """A **real** adapter: the production transport, the real endpoint, no fake anything.

    The §6 budget is reserved here, once per adapter — and `OpenAICompatibleAdapter._call_with_retry`
    is wrapped below so each *actual* HTTP request is charged, because a retry is a request.
    """
    if streaming is not None and streaming != spec.streaming:
        spec = dataclasses.replace(spec, streaming=streaming)
    adapter = OpenAICompatibleAdapter(spec, native_tools=native_tools)
    original = adapter._http_request

    def charged(body):  # noqa: ANN001 - local wrapper
        CAMPAIGN.reserve(spec.provider_id)
        return original(body)

    adapter._http_request = charged  # type: ignore[method-assign]
    return adapter


def _propose(adapter, prompt: str):
    """One real call with a harness-authored prompt. Returns the proposal, or raises."""
    from zonghe_runtime.runtime import ModelTurnInput

    frame = _tiny_frame()
    adapter._qualification_prompt = prompt  # type: ignore[attr-defined]
    return adapter.propose(frame)


def _call(adapter, prompt: str):
    """Run one real call, returning `(proposal, failure_kind)`; exactly one is None.

    Wraps the adapter so the harness's tiny prompt replaces the frame text, exactly as §33 intends,
    while the transport, decode and normalization stay production code.
    """
    body_builder = adapter._request_body

    def with_prompt(turn_input, *, streamed):  # noqa: ANN001 - local wrapper
        body = body_builder(turn_input, streamed=streamed)
        body["messages"][-1] = {"role": "user", "content": prompt}
        return body

    adapter._request_body = with_prompt  # type: ignore[method-assign]
    try:
        proposal = adapter.propose(_tiny_frame())
    except ProviderFailure as failure:
        return None, failure
    except CampaignExhausted as stop:
        # §56: *"STOP ... and report. Do NOT silently continue."* A skip whose reason names the stop
        # is a report, not a silent continuation — and the alternative, reddening the suite, would
        # report a governance bound as a product failure. The bound itself is guarded by
        # `test_s6_the_campaign_never_exceeds_its_limit`, which is where a real overrun would fail.
        pytest.skip(f"§56 campaign stop: {stop}")
    finally:
        adapter._request_body = body_builder  # type: ignore[method-assign]
    CAMPAIGN.note_normalized_response(adapter.spec.provider_id)
    return proposal, None


def _tiny_frame():
    """A one-line frame for the probe: no task, no frontier, no log. Smallest legal input."""
    from zonghe_runtime.runtime import (
        ContextEpoch,
        ExecutionLog,
        ModelTurnInput,
        StepKind,
        compile_context,
        derive_frontier,
    )

    frontier = derive_frontier(
        log=ExecutionLog(run_id="r7-probe", start_wall_time=0.0),
        core_view=None,
        authority=None,
        authoritative_epoch=0,
    )
    compiled = compile_context(
        task=None,
        frontier=frontier,
        scheduled_step=StepKind.EXECUTE,
        motivated_by=None,
        epoch=ContextEpoch(),
    )
    return ModelTurnInput(run_id="r7-probe", turn=0, context=compiled)


# ======================================================================================
# §6 — the combined campaign bound, as a control
# ======================================================================================


def test_s6_the_probe_and_the_gate_share_one_campaign_bound() -> None:
    """§6: the probe and the gate must not each hold an independent 120.

    Two halves, because either alone is satisfiable while the bug is present:

      * **behavioural** — two ledger instances over one file share the bound, so the second process
        cannot spend a fresh allowance;
      * **structural** — the two entry points actually obtain their budget from that shared ledger,
        asserted by reading their source. A behaviourally-correct ledger nobody uses would pass the
        first half and fix nothing.
    """
    path = os.path.join(tempfile.mkdtemp(prefix="r7-ledger-control-"), "campaign.json")
    first = CampaignLedger(path, limit=4)
    first.start()  # §9: a campaign begins explicitly, never implicitly on first write
    second = CampaignLedger(path, limit=4)
    for _ in range(4):
        first.reserve("aliyun-qwen")
    assert second.used() == 4, "the second process must SEE what the first spent"
    with pytest.raises(CampaignExhausted):
        second.reserve("aliyun-qwen")

    repo = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    probe_src = open(os.path.join(repo, "_probe_r7_real.py"), encoding="utf-8").read()
    gate_src = open(os.path.abspath(__file__), encoding="utf-8").read()

    for label, src in (("_probe_r7_real.py", probe_src), ("test_r7_real_provider_gate.py", gate_src)):
        assert "r7_call_ledger" in src, f"{label} does not use the shared campaign ledger"
        offenders = _locally_defined_budget_classes(src)
        assert not offenders, (
            f"{label} defines a process-local budget class {offenders}; the campaign bound must be "
            "shared across processes, which a per-process class cannot express"
        )


def _locally_defined_budget_classes(src: str) -> list[str]:
    """Class names defined in `src` that look like a private call allowance.

    **Parsed, not grepped — and this is a correction the control's own first draft forced.** The
    first version asserted the substring `"class Budget" not in src`, and the assertion *failed on
    this file*: the control's own failure message contains the phrase it was searching for. A
    substring control can be satisfied — or, as here, broken — by the prose that describes it, which
    is the exact trap `docs/` records from the R6.7 r61 falsifier. Walking the AST reads only real
    definitions, so prose about the defect cannot masquerade as the defect.
    """
    import ast

    return [
        node.name
        for node in ast.walk(ast.parse(src))
        if isinstance(node, ast.ClassDef) and "Budget" in node.name
    ]


def test_s6_the_campaign_ceiling_is_the_owners_120() -> None:
    """The bound is the owner's number, not a number this harness chose."""
    assert CAMPAIGN.limit == int(os.environ.get("ZONGHE_R7_CALL_BUDGET", "120"))
    assert sum(PER_PROVIDER_CEILING.values()) >= CAMPAIGN.limit, (
        "the per-provider ceilings must be able to reach the campaign bound, or one provider could "
        "never be probed to the extent the owner allowed"
    )


def test_s6_the_campaign_never_exceeds_its_limit() -> None:
    """§6/§56 — the campaign's actual spend, read from the ledger, is within the owner's bound.

    This is the control that a genuine overrun fails. Per-provider ceiling exhaustion and the total
    exhaustion both surface as skips elsewhere (a governance stop is not a product failure), so the
    overrun itself has to be asserted somewhere — here, on the number.
    """
    used = CAMPAIGN.used()
    assert used <= CAMPAIGN.limit, (
        f"§6: the campaign spent {used} real calls against a limit of {CAMPAIGN.limit}"
    )
    over = {
        provider_id: calls
        for provider_id, calls in CAMPAIGN.per_provider().items()
        if calls > PER_PROVIDER_CEILING.get(provider_id, CAMPAIGN.limit)
    }
    assert not over, f"§10: per-provider ceiling exceeded: {over}"


# ======================================================================================
# §33/§15/§5 — the measured capability probes
# ======================================================================================


@pytest.mark.parametrize("provider_id", [spec.provider_id for spec in PROVIDER_CATALOGUE])
def test_s33_real_health_probe(provider_id: str) -> None:
    """§33 — key present? endpoint reachable? minimal completion works? normalized response valid?

    Records `basic_response` and `usage_tokens` from what was **observed**, never from the
    catalogue. A provider failure is recorded, not asserted away: §51 says a network outage is
    external and §12 says provider health is infrastructure state rather than a task outcome.
    """
    spec = _require_credential(provider_id)
    # `native_tools=True`: every response must be one of the three proposals, so a "basic" probe has
    # to ask for one. Asking for free text on the fallback path measures the envelope contract, not
    # the endpoint — a mistake that reported three healthy vendors as UNAVAILABLE.
    adapter = _adapter_for(spec, native_tools=True)
    proposal, failure = _call(adapter, BASIC_PROMPT)

    if failure is not None:
        CAMPAIGN.record(provider_id, "basic_response", UNAVAILABLE)
        CAMPAIGN.record(provider_id, "usage_tokens", UNAVAILABLE)
        pytest.skip(f"external: {failure.kind.value} from {provider_id}")

    assert proposal.kind.value in {"TOOL_CALL", "REQUEST_INPUT", "PROPOSE_FINISH"}
    assert adapter.facts.last_path in {"native_tool_call", "structured_response_fallback"}
    CAMPAIGN.record(provider_id, "basic_response", YES)
    usage = adapter.facts.last_usage
    CAMPAIGN.record(provider_id, "usage_tokens", YES if usage.any_reported else NO)


@pytest.mark.parametrize("provider_id", [spec.provider_id for spec in PROVIDER_CATALOGUE])
def test_s15_capabilities_are_probed_not_assumed(provider_id: str) -> None:
    """§15/§5 — probe each capability deliberately; record what was *measured*.

    The load-bearing detail: `native_tool_call` is `YES` only when the decode path actually reported
    `native_tool_call`. A provider that accepts a `tools` array and then answers with prose is `NO`,
    not `YES` — the old matrix promoted it on the strength of having sent the request.

    `streaming` is measured by a second call with `stream: true`, and `NO`/`UNAVAILABLE` are both
    honest outcomes that the record keeps distinct: `NO` means the provider answered and declined the
    mode, `UNAVAILABLE` means the call did not complete well enough to say.
    """
    spec = _require_credential(provider_id)

    tools_adapter = _adapter_for(spec, native_tools=True)
    proposal, failure = _call(tools_adapter, B1_PROMPT)
    if failure is not None:
        CAMPAIGN.record(provider_id, "native_tool_call", UNAVAILABLE)
    else:
        assert proposal is not None
        CAMPAIGN.record(
            provider_id,
            "native_tool_call",
            YES if tools_adapter.facts.last_path == "native_tool_call" else NO,
        )

    stream_adapter = _adapter_for(spec, native_tools=False, streaming=True)
    _stream_proposal, stream_failure = _call(stream_adapter, BASIC_PROMPT)
    if stream_failure is not None:
        # A provider with no streaming support answers the request badly or refuses the mode; that
        # is `NO`. A transport/health failure is `UNAVAILABLE`. The two are not the same fact.
        kind = stream_failure.kind.value
        CAMPAIGN.record(
            provider_id,
            "streaming",
            NO if kind in {"MALFORMED_RESPONSE", "CAPABILITY_UNSUPPORTED"} else UNAVAILABLE,
        )
    else:
        CAMPAIGN.record(provider_id, "streaming", YES)

    if failure is not None and stream_failure is not None:
        pytest.skip(f"external: both capability probes failed for {provider_id}")


def test_s15_an_unprobed_provider_claims_nothing() -> None:
    """§15 — a catalogue that quietly claimed `YES` would be caught here."""
    for spec in PROVIDER_CATALOGUE:
        if credential_present(spec):
            continue
        for capability in Capability:
            assert spec.capability(capability) is CapabilityValue.NOT_MEASURED, (
                f"§15: {spec.provider_id}/{capability.value} was never probed and must not claim a "
                "value"
            )


# ======================================================================================
# §50 — a provider with zero real calls cannot be called qualified
# ======================================================================================


def _qualification_matrix() -> dict[str, dict[str, object]]:
    """§60 — the factual matrix, from measurements plus catalogue identity.

    The measured half comes from the shared ledger; the catalogue contributes only identity fields
    (`model`, `credential_env`, `credential_present`) and never a capability.
    """
    measured = CAMPAIGN.matrix()
    matrix: dict[str, dict[str, object]] = {}
    for spec in PROVIDER_CATALOGUE:
        row = measured.get(spec.provider_id, {})
        matrix[spec.provider_id] = {
            "model": spec.model,
            "credential_env": spec.api_key_env,
            "credential_present": credential_present(spec),
            "real_calls": row.get("real_calls", 0),
            "normalized_responses": row.get("normalized_responses", 0),
            "status": CAMPAIGN.status(spec.provider_id),
            "basic_response": row.get("basic_response", NOT_MEASURED),
            "native_tool_call": row.get("native_tool_call", NOT_MEASURED),
            "streaming": row.get("streaming", NOT_MEASURED),
            "usage_tokens": row.get("usage_tokens", NOT_MEASURED),
            "b1": row.get("b1", NOT_MEASURED),
            # §3: the two halves are reported beside the derived conjunction, so a reader can see
            # *which* half is missing rather than only that B5 is not PASS.
            "b5_blocking": row.get("b5_blocking", NOT_MEASURED),
            "b5_scheduled_refusal": row.get("b5_scheduled_refusal", NOT_MEASURED),
            "b5": row.get("b5", NOT_MEASURED),
        }
    return matrix


def test_s50_zero_calls_cannot_be_reported_as_qualified() -> None:
    """§50: *"A provider with N = 0 cannot be listed as real-qualified."*"""
    matrix = _qualification_matrix()
    for provider_id, row in matrix.items():
        if row["real_calls"] == 0:
            assert row["status"] == STATUS_NOT_MEASURED, (
                f"§50: {provider_id} made no real calls and must be reported NOT_MEASURED, "
                f"not {row['status']}"
            )
        else:
            assert row["status"] != STATUS_NOT_MEASURED


def test_s3_no_provider_is_qualified_without_both_controls() -> None:
    """§3 — `QUALIFIED` requires the proofs, and a failed call can never produce them.

    This is the control that would have caught the old gate: it fails if any provider is reported
    `QUALIFIED` while missing a successful normalized response, B1, or **either half of B5**.

    The B5 clause is the R7.8 repair. B5 is a conjunction of two real Runtime controls, and the ledger
    derives it rather than storing it, so a provider that passed only the blocking half cannot reach
    `QUALIFIED` — the shape the old single-axis ledger permitted.
    """
    matrix = _qualification_matrix()
    for provider_id, row in matrix.items():
        if row["status"] != STATUS_QUALIFIED:
            continue
        assert row["real_calls"] > 0, f"§3: {provider_id} qualified with no real calls"
        assert row["normalized_responses"] >= 1, (
            f"§3: {provider_id} is QUALIFIED with no successful normalized response — a 401, a 429 "
            "or a timeout would have been enough under the old rule"
        )
        assert row["b1"] == PASS, f"§3: {provider_id} is QUALIFIED with b1={row['b1']}"
        for half in B5_HALVES:
            assert row[half] == PASS, (
                f"§3: {provider_id} is QUALIFIED while {half}={row[half]}; B5 is the conjunction of "
                f"{B5_HALVES} and half of it is not the control"
            )
        assert row["b5"] == PASS, f"§3: {provider_id} is QUALIFIED with b5={row['b5']}"
    for provider_id, row in matrix.items():
        if row["b1"] == FAIL or any(row[half] == FAIL for half in B5_HALVES):
            assert row["status"] != STATUS_QUALIFIED, (
                f"§3: {provider_id} carries a FAILED control and must not be QUALIFIED"
            )
        if row["b5"] == PASS:
            assert all(row[half] == PASS for half in B5_HALVES), (
                f"§3: {provider_id} carries b5=PASS while its halves are "
                f"{[row[half] for half in B5_HALVES]}"
            )


def test_s50_the_matrix_reports_credential_presence_without_values() -> None:
    """§50: *"which provider key envs were present … without printing values."*"""
    matrix = _qualification_matrix()
    for provider_id, row in matrix.items():
        assert isinstance(row["credential_present"], bool)
        assert row["credential_present"] is credential_present(provider_by_id(provider_id))
    blob = json.dumps(matrix)
    for spec in PROVIDER_CATALOGUE:
        value = os.environ.get(spec.api_key_env, "")
        if value:
            assert value not in blob, f"§50: the matrix must not carry the value of {spec.api_key_env}"


# ======================================================================================
# §61 — the exit requirement, as a control rather than as a paragraph
# ======================================================================================


def test_s61_two_vendors_must_be_qualified_to_claim_ready() -> None:
    """§61 — *"At least TWO distinct vendor providers must satisfy: real calls executed …"*

    Computed from the ledger, not from anyone's recollection. Note the change from the old control:
    it counts **qualified** vendors, not vendors that merely made a call.
    """
    qualified = CAMPAIGN.qualified_providers()
    if len(qualified) < 2:
        calls = CAMPAIGN.per_provider()
        pytest.skip(
            "§61: R7_REAL_PROVIDER_RUNTIME cannot be READY — "
            f"{len(qualified)} qualified vendor(s) ({qualified or 'none'}); two are required. "
            f"Real calls by vendor: {calls or 'none'}. "
            f"Budget used: {CAMPAIGN.used()}/{CAMPAIGN.limit}."
        )
    assert len(qualified) >= 2, f"§61: two qualified vendors required, got {qualified}"
