"""G01 feedback consumer (G01.1/G01.2/G01.3): the missing link from a FAILED
automatic check to the model, inside the SAME Native run.

Every fixture is synthetic: no real profile, credential, private data, model
service or GUI is read. The Core peer is the same real local 0.5 subprocess the
other native contract tests use, on a disposable offline admission.

The module under test (``runtime/repair_feedback_consumer.py``) is this slice's
deliverable, so the DTO tests import it lazily through :func:`consumer_dto` and
fail with a labeled seam-absent assertion before the seam exists. The session
tests observe only pre-existing seams (the C2 registration gate, the durable
event stream and the provider request body) and therefore redden on behaviour.

R1 eligibility matrix      -> test_r1_*
R2 FINAL_KNOWN+CURRENT     -> test_r2_*
R3 non-final states        -> test_r3_*
R4 refusal classification  -> test_r4_*
R5 finite limits           -> test_r5_*
R6 no leakage              -> test_r6_*
"""
import json
import sys
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from test_upg1_session_v05_composition import bounds, CORE, RUNTIME
from test_gap_g01_model_recovery import (Counters, Transport, build_adapter,
                                         chat_reply, make_session, provider_config)
from test_gap_g01_repair_diagnostics import repair_host_files, run_failed_check, session_for

from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
from zonghe_runtime.runtime.session import RuntimeSession


def consumer_dto():
    try:
        from zonghe_runtime.runtime import repair_feedback_consumer
    except ImportError as exc:  # pragma: no cover - RED phase marker only
        raise AssertionError(
            "G01 CONSUMER SEAM ABSENT: runtime/repair_feedback_consumer.py is not implemented yet"
        ) from exc
    return repair_feedback_consumer


# --------------------------------------------------------------------------------------
# Synthetic C1 receipts (the real strict mirror, populated from a synthetic fact).
# --------------------------------------------------------------------------------------

BINDING = dict(task_id="T-G01-CONSUMER", run_id="T-G01-CONSUMER:g01-consumer",
               workspace_id="ws-synthetic", authority_revision=1, engine_generation=1,
               holder="runtime-session-test", owner_epoch=1, authority_digest="a" * 64)


def receipt_for(*, finality="FINAL_KNOWN", freshness="CURRENT", satisfied=False,
                status="FAILED", exit_code=1, reason="exit-1-expected-0",
                evidence_id="checked-consumer-1", check_id="synthetic-check",
                policy_digest="b" * 64, recorded=None, reader=None):
    from zonghe_runtime.runtime.real_core_client_v05 import NativeRepairFeedbackReceiptV1
    evidence = dict(BINDING, evidence_id=evidence_id, idempotency_key="checked:inv-1",
                    demand_id="demand-1", invocation_id="inv-1", reservation_id="res-1",
                    stdout_artifact_id="inv-1:stdout", stderr_artifact_id="inv-1:stderr",
                    exit_code=exit_code, status=status, capture_complete=True,
                    isolation_admission_id=None, satisfied=satisfied, reason=reason,
                    verification_source="HOST_ATTESTED", execution_binding={},
                    checker_identity="c" * 64, snapshot=[], artifacts=[])
    demand = dict(BINDING, invocation_id="inv-1", demand_id="demand-1",
                  check=dict(check_id=check_id, criterion_ids=["read-note"],
                             argv=["python", "checks/synthetic.py"], cwd=".", timeout_s=60),
                  environment_recipe=None, snapshot=[], mutation_frontier="d" * 64,
                  actual_args={"commands": [["python", "checks/synthetic.py"]]},
                  expires_at="2999-01-01T00:00:00Z")
    return NativeRepairFeedbackReceiptV1.model_validate(dict(
        version=1, reader_binding=reader or BINDING, recorded_binding=recorded or BINDING,
        admitted_policy_digest=policy_digest, current_policy_digest=policy_digest,
        demand=demand, evidence=evidence, freshness=freshness, finality=finality, reason=None))


class FakeFeedbackCore:
    """The two Core facts the consumer may ask for, plus a counted query."""

    protocol = "ZR-ABI/0.5"

    def __init__(self, receipts):
        self.receipts = receipts
        self.queries = []

    def host_repair_scope(self):
        from zonghe_runtime.runtime.native_repair import HostRepairScopeV1
        return HostRepairScopeV1(task_id="T-G01-CONSUMER", holder="runtime-session-test",
                                 owner_epoch=1, authority_revision=1, engine_generation=1,
                                 workspace_id="ws-synthetic", capabilities=("read", "write"),
                                 verification_phase_version=None, policy_version=1,
                                 policy_mode="model_coding_nonphase")

    def read_native_check_feedback_v1(self, *, evidence_id):
        self.queries.append(evidence_id)
        value = self.receipts.get(evidence_id)
        if value is None:
            from zonghe_runtime.runtime.real_core_client_v05 import CoreV05Refused
            raise CoreV05Refused("REPAIR_EVIDENCE_NOT_FOUND")
        return value


def consumer(core, *, candidate=(), run_id="T-G01-CONSUMER:g01-consumer",
             reconfirm=lambda: None, **limits):
    dto = consumer_dto()
    return dto.RepairFeedbackConsumer(core=core, run_id_provider=lambda: run_id,
                                      reconfirm=reconfirm,
                                      candidate_evidence=lambda: tuple(candidate), **limits)


# --------------------------------------------------------------------------------------
# R1: eligibility matrix — no consumer fact, zero Core feedback queries.
# --------------------------------------------------------------------------------------

def test_r1_session_consumer_is_absent_on_every_unqualified_shape(tmp_path):
    # (a) no explicit trusted C0 policy.
    value = repair_host_files(tmp_path / "no-c0", policy=False)
    session = session_for(value)
    try:
        assert session._native_feedback_consumer() is None
    finally:
        session.close()
    # (b) a verification phase.
    value = repair_host_files(tmp_path / "phase")
    config = dict(value["config"])
    config["verification_hooks"] = {"version": 1, "enabled_generation": 1, "enabled_tool_ids": [],
                                    "environment_profiles": {}}
    value["host"].write_text(json.dumps(config), encoding="utf-8")
    session = session_for(value)
    try:
        assert session._native_feedback_consumer() is None
    finally:
        session.close()
    # (c) a non-v2 model.
    value = repair_host_files(tmp_path / "nonv2")

    class NonV2:
        contract_version = 1

    session = session_for(value, model=NonV2())
    try:
        assert session._native_feedback_consumer() is None
    finally:
        session.close()
    # (d) no model at all.
    value = repair_host_files(tmp_path / "nomodel")
    session = session_for(value, model=None)
    try:
        assert session._native_feedback_consumer() is None
    finally:
        session.close()
    # (e) the Native Core is not THIS broker's budget owner.
    value = repair_host_files(tmp_path / "budget")
    session = session_for(value)
    try:
        assert session._native_feedback_consumer() is not None
        session.broker.budget_core = object()
        assert session._native_feedback_consumer() is None
    finally:
        session.close()


def test_r1_unqualified_loop_never_queries_core_feedback(tmp_path):
    """The whole run, not just the factory: zero Core feedback calls."""
    value = repair_host_files(tmp_path, policy=False)
    counters = Counters()
    transport = Transport([chat_reply(), chat_reply(calls=(), text="done")])
    adapter = build_adapter(provider_config(), transport, counters)
    session = make_session(adapter, value["workspace"], value["host"], value["profile"], tmp_path)
    calls = []
    original = session.core.read_native_check_feedback_v1

    def counting(*, evidence_id):
        calls.append(evidence_id)
        return original(evidence_id=evidence_id)

    session.core.read_native_check_feedback_v1 = counting
    session._last_verification_state = dict(state="EVIDENCE_RECORDED", checks=[
        dict(state="EVIDENCE_RECORDED", evidence_id="checked-should-not-be-read", satisfied=False)])
    try:
        session.open(spec_ref="T-G01-C2T4", idempotency_key="g01-consumer-r1")
        result = session.execute_loop()
        assert result.outcome.value == "RESPONSE_ENDED"
        assert calls == []
    finally:
        session.close()


def test_r1_reconfirm_is_re_evaluated_on_every_use():
    dto = consumer_dto()
    calls = {"n": 0}

    def reconfirm():
        calls["n"] += 1
        return None if calls["n"] < 3 else "REPAIR_FEEDBACK_PHASE_NOT_SUPPORTED"

    core = FakeFeedbackCore({"checked-1": receipt_for()})
    engine = consumer(core, candidate=("checked-1",), reconfirm=reconfirm)
    assert engine.eligible() is True
    assert engine.eligible() is True
    assert engine.eligible() is False
    decision = engine.consider(evidence_id="checked-1", prompts={}, notes={})
    assert decision.action == "NONE" and decision.reason == "REPAIR_FEEDBACK_PHASE_NOT_SUPPORTED"
    assert core.queries == []


# --------------------------------------------------------------------------------------
# R2: FINAL_KNOWN + CURRENT + satisfied=False -> exactly one bounded prompt, in the
# next model input, durable across a restart without a duplicate injection.
# --------------------------------------------------------------------------------------

def _failed_session(tmp_path, *, idempotency_key="g01-consumer-r2", replies=None):
    value = repair_host_files(tmp_path)
    counters = Counters()
    transport = Transport(replies or [chat_reply(calls=(), text="acknowledged")])
    adapter = build_adapter(provider_config(), transport, counters)
    session = make_session(adapter, value["workspace"], value["host"], value["profile"], tmp_path)
    return value, session, transport, counters


def _seed_failed_check(session, value):
    """The real C1/C2 flow on the real Core: a checker exits 1, evidence is FINAL_KNOWN."""
    facts = run_failed_check(session.core, value)
    session._last_verification_state = dict(state="EVIDENCE_RECORDED", checks=[
        dict(state="EVIDENCE_RECORDED", evidence_id=facts["evidence_id"], satisfied=False)])
    return facts


def _feedback_events(session):
    out = []
    for linked in session._log.entries:
        try:
            item = json.loads(linked.entry.detail)
        except (ValueError, TypeError):
            continue
        if isinstance(item, dict) and item.get("event") == "NATIVE_REPAIR_FEEDBACK":
            out.append(item)
    return out


def _request_bodies(transport):
    return [request.body.decode("utf-8", errors="replace") for request in transport.requests]


def test_r2_failed_check_becomes_one_bounded_prompt_in_the_next_model_input(tmp_path):
    dto = consumer_dto()
    value, session, transport, counters = _failed_session(tmp_path)
    try:
        session.open(spec_ref="T-G01-C2T4", idempotency_key="g01-consumer-r2")
        facts = _seed_failed_check(session, value)
        result = session.execute_loop()
        assert result.outcome.value == "RESPONSE_ENDED", result.termination_reason
        events = _feedback_events(session)
        assert len(events) == 1, events
        fact = events[0]
        assert fact["kind"] == "CHECK_FAILED"
        assert fact["evidence_id"] == facts["evidence_id"]
        assert fact["freshness"] == "CURRENT" and fact["finality"] == "FINAL_KNOWN"
        assert fact["check_id"] == "synthetic-check" and fact["check_status"] == "FAILED"
        assert fact["exit_code"] == 1 and fact["residual"] == "exit-1-expected-0"
        prompt = dto.RepairFeedbackPromptV1.model_validate(
            {key: value for key, value in fact.items() if key not in ("event", "version", "shrunk")})
        assert len(prompt.canonical_bytes()) <= dto.DEFAULT_MAX_PROMPT_BYTES
        assert prompt.next_actions == ("read_repair_diagnostic", "propose_corrected_action")
        # The prompt reached the model through the ONE existing context path.
        bodies = _request_bodies(transport)
        assert len(bodies) == 1
        assert "CORE_CHECK_FEEDBACK" in bodies[0]
        assert facts["evidence_id"] in bodies[0]
        assert prompt.feedback_key in bodies[0]
        # It was committed BEFORE the frame that carried it.
        assert session._last_loop.last_log is not None
    finally:
        session.close()


def test_r2_restart_reuses_the_same_prompt_without_a_duplicate_injection(tmp_path):
    """A run paused after the fact was committed resumes with the SAME prompt, once."""
    value = repair_host_files(tmp_path)
    counters = Counters()
    transport = Transport([chat_reply(calls=(("read_file", {"path": "notes.txt"}),)),
                           chat_reply(calls=(("read_file", {"path": "notes.txt"}),))])
    adapter = build_adapter(provider_config(), transport, counters)
    session = make_session(adapter, value["workspace"], value["host"], value["profile"], tmp_path)
    original_invoke = session.broker.adapters["read_file"].invoke

    def pause_on_second_effect(call):
        result = original_invoke(call)
        if len(session.broker.adapters["read_file"].invocations) == 2:
            session.inbox_service.submit(request_id="pause", kind="control", content="pause",
                                         payload={"verb": "pause"})
        return result

    session.broker.adapters["read_file"].invoke = pause_on_second_effect
    try:
        session.open(spec_ref="T-G01-C2T4", idempotency_key="g01-consumer-r2r")
        facts = _seed_failed_check(session, value)
        first = session.execute_loop()
        assert first.termination_reason == "USER_PAUSE", first.termination_reason
        assert len(_feedback_events(session)) == 1
        host, profile = session.native_host_config, session.permission_profile
        run_id = session.run_id
        key = _feedback_events(session)[0]["feedback_key"]
    finally:
        session.close()
    counters2 = Counters()
    transport2 = Transport([chat_reply(calls=(), text="second")])
    adapter2 = build_adapter(provider_config(), transport2, counters2)
    session2 = make_session(adapter2, value["workspace"], host, profile, tmp_path)
    try:
        session2.open(spec_ref="T-G01-C2T4", idempotency_key="g01-consumer-r2r")
        assert session2.run_id == run_id
        session2.inbox_service.submit(request_id="resume", kind="control", content="resume",
                                      payload={"verb": "resume"})
        # The dispatcher's checkpoint is the same durable fact; the consumer would
        # see it again, but the loop replay already holds the committed prompt.
        session2._last_verification_state = dict(state="EVIDENCE_RECORDED", checks=[
            dict(state="EVIDENCE_RECORDED", evidence_id=facts["evidence_id"], satisfied=False)])
        result = session2.execute_loop()
        assert result.outcome.value == "RESPONSE_ENDED", result.termination_reason
        events = _feedback_events(session2)
        assert len(events) == 1, "a restart must not inject the same fact twice"
        bodies = _request_bodies(transport2)
        assert bodies and "CORE_CHECK_FEEDBACK" in bodies[0]
        assert facts["evidence_id"] in bodies[0]
        assert key in bodies[0]
    finally:
        session2.close()


def test_r2_prompt_is_byte_capped_and_shrinks_by_whole_fields_only():
    dto = consumer_dto()
    core = FakeFeedbackCore({"checked-1": receipt_for(reason="exit-1-expected-0")})
    engine = consumer(core, max_prompt_bytes=dto.DEFAULT_MAX_PROMPT_BYTES)
    decision = engine.consider(evidence_id="checked-1", prompts={}, notes={})
    assert decision.action == "PROMPT"
    prompt = decision.prompt
    full = len(prompt.canonical_bytes())
    assert full <= dto.DEFAULT_MAX_PROMPT_BYTES
    # Shrinking drops the residual code as a WHOLE field; it never truncates text.
    tight = consumer(core, max_prompt_bytes=full - 1)
    shrunk = tight.consider(evidence_id="checked-1", prompts={}, notes={})
    assert shrunk.action == "PROMPT" and shrunk.reason == "REPAIR_FEEDBACK_PROMPT_SHRUNK"
    assert shrunk.prompt.residual is None
    assert shrunk.prompt.evidence_id == prompt.evidence_id
    # Below every candidate the consumer refuses rather than shipping half a fact.
    refused = consumer(core, max_prompt_bytes=1).consider(
        evidence_id="checked-1", prompts={}, notes={})
    assert refused.action == "NONE" and refused.reason == "REPAIR_FEEDBACK_PROMPT_LIMIT"


# --------------------------------------------------------------------------------------
# R3: PENDING_USAGE / UNKNOWN / CONFLICT / STALE -> no prompt, a named reason.
# --------------------------------------------------------------------------------------

@pytest.mark.parametrize("state,expected", [
    (dict(finality="PENDING_USAGE"), "REPAIR_FEEDBACK_FINALITY_PENDING_USAGE"),
    (dict(finality="UNKNOWN"), "REPAIR_FEEDBACK_FINALITY_UNKNOWN"),
    (dict(finality="CONFLICT"), "REPAIR_FEEDBACK_FINALITY_CONFLICT"),
    (dict(freshness="STALE"), "REPAIR_FEEDBACK_STALE"),
    (dict(satisfied=True, status="SUCCEEDED", exit_code=0, reason=None),
     "REPAIR_FEEDBACK_CHECK_SATISFIED"),
])
def test_r3_non_admitted_states_produce_no_prompt_and_a_named_reason(state, expected):
    dto = consumer_dto()
    core = FakeFeedbackCore({"checked-1": receipt_for(**state)})
    engine = consumer(core)
    decision = engine.consider(evidence_id="checked-1", prompts={}, notes={})
    assert decision.action == "NONE" and decision.prompt is None
    assert decision.reason == expected
    assert core.queries == ["checked-1"]
    # And the constructor refuses to ship such a fact even if asked directly.
    with pytest.raises(dto.FeedbackRefused):
        dto.build_check_prompt(receipt=core.receipts["checked-1"], run_id=BINDING["run_id"],
                               task_id=BINDING["task_id"], authority_revision=1, round_index=1)


def test_r3_stale_takes_precedence_over_finality_and_is_recorded_once(tmp_path):
    """A STALE + FINAL_KNOWN failed check writes only a named note, never a fact."""
    value, session, transport, counters = _failed_session(tmp_path, idempotency_key="g01-consumer-r3")
    try:
        session.open(spec_ref="T-G01-C2T4", idempotency_key="g01-consumer-r3")
        session.core.read_native_check_feedback_v1 = lambda *, evidence_id: receipt_for(
            freshness="STALE", evidence_id=evidence_id)
        session._last_verification_state = dict(state="EVIDENCE_RECORDED", checks=[
            dict(state="EVIDENCE_RECORDED", evidence_id="checked-stale", satisfied=False)])
        result = session.execute_loop()
        assert result.outcome.value == "RESPONSE_ENDED"
        assert _feedback_events(session) == []
        notes = [json.loads(linked.entry.detail) for linked in session._log.entries
                 if "NATIVE_REPAIR_FEEDBACK_NOTE" in linked.entry.detail]
        assert notes and notes[0]["reason"] == "REPAIR_FEEDBACK_STALE"
    finally:
        session.close()


# --------------------------------------------------------------------------------------
# R4: NOT_STARTED may carry a scope suggestion; UNKNOWN_EFFECT / CANCELLED stay stopped.
# --------------------------------------------------------------------------------------

@pytest.mark.parametrize("kwargs,expected", [
    (dict(refused_before_start=True, started=False, outcome_known=False, cancelled=False, replayable=False),
     "NOT_STARTED"),
    (dict(refused_before_start=False, started=True, outcome_known=False, cancelled=False, replayable=True),
     "UNKNOWN_EFFECT"),
    (dict(refused_before_start=False, started=False, outcome_known=False, cancelled=True, replayable=True),
     "CANCELLED"),
    (dict(refused_before_start=False, started=False, outcome_known=False, cancelled=False, replayable=False),
     "NON_REPLAYABLE"),
])
def test_r4_classification_uses_only_proven_facts(kwargs, expected):
    dto = consumer_dto()
    assert dto.classify_repair_refusal(**kwargs) == expected


def test_r4_only_not_started_gets_a_scope_suggestion_others_stop_named():
    dto = consumer_dto()
    core = FakeFeedbackCore({})
    snapshot = SimpleNamespace(allowed_paths=("src/",), must_not_modify=("tests/",))
    engine = consumer(core)
    not_started = engine.consider_refusal(classification="NOT_STARTED",
                                          refusal_reason="undeclared effect class",
                                          scope_snapshot=snapshot, prompts={}, notes={})
    assert not_started.action == "PROMPT"
    prompt = not_started.prompt
    assert prompt.kind == "REFUSAL_NOT_STARTED" and prompt.scope is not None
    assert prompt.scope.allowed_paths == ("src/",) and prompt.scope.must_not_modify == ("tests/",)
    assert prompt.next_actions == ("propose_action_inside_allowed_paths",)
    assert prompt.evidence_id is None and prompt.check_id is None
    for classification, reason in (("UNKNOWN_EFFECT", "REPAIR_REFUSAL_UNKNOWN_EFFECT"),
                                   ("CANCELLED", "REPAIR_REFUSAL_CANCELLED"),
                                   ("NON_REPLAYABLE", "REPAIR_REFUSAL_NON_REPLAYABLE")):
        decision = engine.consider_refusal(classification=classification,
                                           refusal_reason="irrelevant",
                                           scope_snapshot=snapshot, prompts={}, notes={})
        assert decision.action == "STOP" and decision.prompt is None
        assert decision.reason == reason


def test_r4_loop_advances_on_a_proven_not_started_refusal_with_one_suggestion(tmp_path):
    """The v2 loop seam, driven through the fakecore rig: a never-started refusal
    becomes one durable scope suggestion and the run continues."""
    dto = consumer_dto()
    from fakecore import FakeCore
    from conftest import build_loop
    from zonghe_runtime.runtime import CriterionFact, SchedulerConfig, TaskAuthoritySnapshot
    from zonghe_runtime.runtime.model_turns import ModelAction, ModelTurnResult, ModelUsage, TurnTermination

    class FakeV2:
        contract_version = 2

        def __init__(self):
            self.recorded = []

        def name(self):
            return "fake-v2"

        def bind_tools(self, *args, **kwargs):
            pass

        def next_turn(self, turn_input):
            return ModelTurnResult("t1", "chat_completions", TurnTermination.ACTIONS, "",
                                   (ModelAction("c1", "mystery_tool", {}, "digest", "binding"),),
                                   ModelUsage(total_tokens=10))

        def validate_action(self, action, allow_shape_feedback=False):
            return SimpleNamespace(ok=True, error=None, argument=None, detail=None)

        def record_tool_result(self, action, text, artifact_id=""):
            self.recorded.append((action.call_id, text, artifact_id))

        def restore_history(self, entries):
            pass

    core = FakeCore()
    adapter = FakeV2()
    task = TaskAuthoritySnapshot(spec_ref="spec-g01-consumer", spec_version=2, authority_revision="rev-1",
                                 criteria=(CriterionFact("C-1", "the edit applies", "edit"),),
                                 allowed_paths=("src/",), must_not_modify=())
    loop, _tools, _registry = build_loop(core=core, adapter=adapter, effects={"edit": (("C-1", "ev-1"),)},
                                         config=SchedulerConfig(max_turns=6), task_authority=task)
    core.protocol = "ZR-ABI/0.5"
    loop.broker.budget_core = core
    loop.feedback_consumer = consumer(FakeFeedbackCore({}), run_id="g01-consumer-r4")
    result = loop.run(spec_ref="spec-g01-consumer", run_id="g01-consumer-r4", start_wall_time=0.0)
    assert "ACTION_REFUSED" not in (result.termination_reason or ""), result.termination_reason
    facts = [json.loads(chained.entry.detail) for chained in loop.last_log.entries
             if "NATIVE_REPAIR_FEEDBACK\"" in chained.entry.detail]
    assert len(facts) == 1, facts
    assert facts[0]["kind"] == "REFUSAL_NOT_STARTED"
    assert facts[0]["scope"]["allowed_paths"] == ["src/"]
    assert facts[0]["next_actions"] == ["propose_action_inside_allowed_paths"]
    # Review H1: the refused call must be CLOSED in the wire history too, or the
    # real adapter refuses the next request with UNRESOLVED_TOOL_BATCH.
    assert adapter.recorded, "the refused call must be recorded as a tool result"
    assert adapter.recorded[0][0] == "c1"
    wire_results = [json.loads(chained.entry.detail) for chained in loop.last_log.entries
                    if '"MODEL_V2_TOOL_RESULT"' in chained.entry.detail
                    and '"c1"' in chained.entry.detail]
    assert wire_results, "the durable log must carry the refusal result for call c1"
    assert wire_results[-1].get("feedback_kind") == "REFUSED_NOT_STARTED"


@pytest.mark.parametrize("consumer_enabled", [True, False])
def test_r4_real_core_session_broker_refusal_reaches_the_next_model_frame(tmp_path, monkeypatch, consumer_enabled):
    value = repair_host_files(tmp_path)
    counters = Counters()
    transport = Transport([
        chat_reply(calls=(("read_repair_diagnostic", {
            "evidence_id": "unread-evidence", "stream": "stdout", "offset": 0, "limit": 64}),)),
        chat_reply(calls=(("read_file", {"path": "notes.txt"}),)),
        chat_reply(calls=(), text="in-scope read completed"),
    ])
    adapter = build_adapter(provider_config(), transport, counters)
    session = session_for(value, model=adapter)
    before = (value["workspace"] / "notes.txt").read_bytes()
    if not consumer_enabled:
        monkeypatch.setattr(session, "_native_feedback_consumer", lambda: None)
    try:
        session.open(spec_ref="T-G01-C2T4", idempotency_key="real-refusal-feedback")
        scope = session.core.host_repair_scope()
        assert scope.policy_mode == "model_coding_nonphase" and {"read", "write"} <= set(scope.capabilities)
        assert session.broker.budget_core is session.core
        assert "read_repair_diagnostic" in session.broker.adapters
        from zonghe_runtime.runtime.real_core_client_v05 import CoreV05Refused
        producer_refusals = []
        original_prepare = session.core.host_prepare_repair_diagnostic_v1
        def observe_prepare(*args, **kwargs):
            try:
                return original_prepare(*args, **kwargs)
            except CoreV05Refused as exc:
                producer_refusals.append(exc.code)
                raise
        monkeypatch.setattr(session.core, "host_prepare_repair_diagnostic_v1", observe_prepare)
        read_outcomes = []
        original_read = session.broker.adapters["read_file"].invoke
        def observe_read(invocation):
            outcome = original_read(invocation)
            read_outcomes.append(outcome)
            return outcome
        monkeypatch.setattr(session.broker.adapters["read_file"], "invoke", observe_read)
        result = session.execute_loop()
        assert producer_refusals == ["REPAIR_EVIDENCE_NOT_FOUND"]
        print("G01_REAL_REFUSAL", json.dumps(dict(consumer_enabled=consumer_enabled,
            core_refusal=producer_refusals[0], termination=result.termination_reason, model_requests=len(transport.requests))))
        facts = []
        wire_results = []
        for linked in session.log.entries:
            try:
                payload = json.loads(linked.entry.detail)
            except (ValueError, TypeError):
                continue
            if payload.get("event") == "NATIVE_REPAIR_FEEDBACK":
                facts.append(payload)
            if payload.get("event") == "MODEL_V2_TOOL_RESULT" and payload.get("feedback_kind") == "REFUSED_NOT_STARTED":
                wire_results.append(payload)
        assert session.broker.adapters["read_repair_diagnostic"].invocations == []
        if consumer_enabled:
            assert result.public_text == "in-scope read completed" and len(transport.requests) == 3
            assert len(facts) == 1 and facts[0]["kind"] == "REFUSAL_NOT_STARTED"
            assert facts[0]["run_id"] == session.run_id and facts[0]["task_id"] == session.core.task_id
            assert facts[0]["scope"]["allowed_paths"] == ["."]
            assert facts[0]["scope"]["must_not_modify"] == ["checks/synthetic.py"]
            assert facts[0]["next_actions"] == ["propose_action_inside_allowed_paths"]
            assert len(wire_results) == 1 and producer_refusals[0] in wire_results[0]["content"]
            next_frame = json.loads(transport.requests[1].body)
            frame_text = json.dumps(next_frame, ensure_ascii=False)
            assert "REFUSAL_NOT_STARTED" in frame_text and "propose_action_inside_allowed_paths" in frame_text
            assert "checks/synthetic.py" in frame_text
            assert len(session.broker.adapters["read_file"].invocations) == 1
            assert len(read_outcomes) == 1 and read_outcomes[0].failed is False
            assert read_outcomes[0].capture_complete is True and read_outcomes[0].output_bytes == len(before)
            assert read_outcomes[0].payload == before.decode("utf-8")
            third_frame = json.loads(transport.requests[2].body)
            messages = third_frame["messages"]
            read_batches = [index for index, message in enumerate(messages)
                if message.get("role") == "assistant" and any(
                    call["id"] == "c0" and call["function"]["name"] == "read_file"
                    for call in message.get("tool_calls", []))]
            assert len(read_batches) == 1
            read_index = read_batches[0]
            following_assistant = next((index for index in range(read_index + 1, len(messages))
                if messages[index].get("role") == "assistant"), len(messages))
            assert [message["content"] for message in messages[read_index + 1:following_assistant]
                if message.get("role") == "tool" and message.get("tool_call_id") == "c0"] == [before.decode("utf-8")]
            occupied = session.core.budget_view()["occupied"]
            assert occupied["requests"] == 3 and occupied["tool_calls"] == 1
        else:
            assert "ACTION_REFUSED" in result.termination_reason and len(transport.requests) == 1
            assert facts == [] and wire_results == []
            assert session.broker.adapters["read_file"].invocations == []
        assert (value["workspace"] / "notes.txt").read_bytes() == before
    finally:
        session.close()


def test_r4_unqualified_consumer_leaves_the_refusal_stop_unchanged(tmp_path):
    """No consumer -> the pre-existing ACTION_REFUSED stop, byte-identical behaviour."""
    from fakecore import FakeCore
    from conftest import build_loop
    from zonghe_runtime.runtime import CriterionFact, SchedulerConfig, TaskAuthoritySnapshot
    from zonghe_runtime.runtime.model_turns import ModelAction, ModelTurnResult, ModelUsage, TurnTermination

    class FakeV2:
        contract_version = 2

        def __init__(self):
            self.recorded = []

        def name(self):
            return "fake-v2"

        def bind_tools(self, *args, **kwargs):
            pass

        def next_turn(self, turn_input):
            return ModelTurnResult("t1", "chat_completions", TurnTermination.ACTIONS, "",
                                   (ModelAction("c1", "mystery_tool", {}, "digest", "binding"),),
                                   ModelUsage(total_tokens=10))

        def validate_action(self, action, allow_shape_feedback=False):
            return SimpleNamespace(ok=True, error=None, argument=None, detail=None)

        def record_tool_result(self, action, text, artifact_id=""):
            self.recorded.append((action.call_id, text, artifact_id))

        def restore_history(self, entries):
            pass

    core = FakeCore()
    adapter = FakeV2()
    task = TaskAuthoritySnapshot(spec_ref="spec-g01-consumer", spec_version=2, authority_revision="rev-1",
                                 criteria=(CriterionFact("C-1", "the edit applies", "edit"),),
                                 allowed_paths=("src/",), must_not_modify=())
    loop, _tools, _registry = build_loop(core=core, adapter=adapter, effects={"edit": (("C-1", "ev-1"),)},
                                         config=SchedulerConfig(max_turns=6), task_authority=task)
    core.protocol = "ZR-ABI/0.5"
    loop.broker.budget_core = core
    result = loop.run(spec_ref="spec-g01-consumer", run_id="g01-consumer-r4b", start_wall_time=0.0)
    assert "ACTION_REFUSED" in (result.termination_reason or "")
    assert adapter.recorded == []


# --------------------------------------------------------------------------------------
# R5: finite per-round limits.
# --------------------------------------------------------------------------------------

def test_r5_round_cap_stops_with_a_processable_reason():
    dto = consumer_dto()
    core = FakeFeedbackCore({"checked-1": receipt_for(evidence_id="checked-1"),
                             "checked-2": receipt_for(evidence_id="checked-2")})
    engine = consumer(core, max_rounds=1)
    first = engine.consider(evidence_id="checked-1", prompts={}, notes={})
    assert first.action == "PROMPT" and first.prompt.round == 1
    prompts = {first.prompt.feedback_key: first.prompt.model_dump(mode="json")}
    second = engine.consider(evidence_id="checked-2", prompts=prompts, notes={})
    assert second.action == "STOP" and second.prompt is None
    assert second.reason == "REPAIR_ROUND_LIMIT"


def test_r5_repeat_signature_with_no_new_evidence_stops():
    """A new evidence id with the SAME failure shape is a repeat, not progress."""
    dto = consumer_dto()
    core = FakeFeedbackCore({"checked-1": receipt_for(evidence_id="checked-1"),
                             "checked-2": receipt_for(evidence_id="checked-2")})
    engine = consumer(core, max_rounds=5, repeat_threshold=1)
    first = engine.consider(evidence_id="checked-1", prompts={}, notes={})
    assert first.action == "PROMPT"
    prompts = {first.prompt.feedback_key: first.prompt.model_dump(mode="json")}
    second = engine.consider(evidence_id="checked-2", prompts=prompts, notes={})
    assert second.action == "STOP" and second.prompt is None
    assert second.reason == "REPAIR_REPEAT_SIGNATURE_NO_NEW_EVIDENCE"


def test_r5_limits_are_finite_and_refuse_nonsense():
    dto = consumer_dto()
    core = FakeFeedbackCore({})
    for bad in (dict(max_rounds=0), dict(max_prompt_bytes=0), dict(repeat_threshold=0),
                dict(max_evidence_per_turn=0)):
        with pytest.raises(ValueError):
            consumer(core, **bad)
    assert dto.DEFAULT_MAX_ROUNDS == 3
    assert dto.DEFAULT_MAX_PROMPT_BYTES == 4096


# --------------------------------------------------------------------------------------
# R6: no leakage of checker source, private material, credentials or arbitrary text.
# --------------------------------------------------------------------------------------

LEAK_MARKERS = ("synthetic check failed: answer not ready", "answer was wrong",
                "checker stderr marker", "checks/synthetic.py", "authorization", "api_key",
                "BEGIN PRIVATE", "sys.stderr")


def test_r6_prompt_never_carries_checker_source_or_private_material():
    dto = consumer_dto()
    core = FakeFeedbackCore({"checked-1": receipt_for(
        reason="synthetic check failed: answer not ready",
        evidence_id="checked-1")})
    engine = consumer(core)
    decision = engine.consider(evidence_id="checked-1", prompts={}, notes={})
    assert decision.action == "PROMPT"
    wire = dto.render_feedback(decision.prompt)
    for marker in LEAK_MARKERS:
        assert marker not in wire, marker
    # An out-of-vocabulary Core reason is omitted as a whole field, never copied.
    assert decision.prompt.residual is None


def test_r6_durable_log_and_restart_request_carry_no_private_material(tmp_path):
    dto = consumer_dto()
    value, session, transport, counters = _failed_session(tmp_path, idempotency_key="g01-consumer-r6")
    try:
        session.open(spec_ref="T-G01-C2T4", idempotency_key="g01-consumer-r6")
        facts = _seed_failed_check(session, value)
        session.execute_loop()
        events = _feedback_events(session)
        assert len(events) == 1
        serialized = json.dumps(events[0], sort_keys=True)
        for marker in LEAK_MARKERS:
            assert marker not in serialized, marker
        assert "stdout" not in serialized and "stderr" not in serialized
        bodies = _request_bodies(transport)
        # Read the Z3 zone the model actually receives: its items are canonical
        # JSON, so the fact's rendered text is recoverable exactly.
        from zonghe_runtime.runtime.repair_feedback_consumer import render_feedback
        payload = {key: value for key, value in events[0].items()
                   if key not in ("event", "version", "shrunk")}
        rendered = render_feedback(dto.RepairFeedbackPromptV1.model_validate(payload))
        z3_items = _z3_items(bodies[0])
        mine = [item for item in z3_items if item.get("key") == f"core-feedback:{events[0]['feedback_key']}"]
        assert len(mine) == 1, "the bounded fact did not reach the model input"
        assert mine[0]["text"] == rendered
        for marker in LEAK_MARKERS:
            assert marker not in rendered, marker
        assert facts["evidence_id"] in rendered
    finally:
        session.close()


def _z3_items(body):
    """The Z3 working-material items from one provider request body."""
    document = json.loads(body)
    texts = [message.get("content") for message in document.get("messages") or ()
             if isinstance(message.get("content"), str)]
    for text in texts:
        for line in text.split("\n"):
            if not line.startswith("<Z3:working-material#"):
                continue
            parsed = json.loads(line.split("> ", 1)[1])
            return list(parsed.get("items") or ())
    return []


def test_r6_prompt_dto_is_strict_and_refuses_extra_or_foreign_fields():
    dto = consumer_dto()
    good = dict(version=1, kind="CHECK_FAILED", feedback_key="a" * 64, signature="b" * 64,
                round=1, run_id="run", task_id="task", authority_revision=1,
                evidence_id="checked-1", check_id="synthetic-check", check_status="FAILED",
                exit_code=1, residual="exit-1-expected-0", freshness="CURRENT",
                finality="FINAL_KNOWN", next_actions=("read_repair_diagnostic", "propose_corrected_action"))
    dto.RepairFeedbackPromptV1.model_validate(good)
    for mutation in (dict(stdout="private raw body"), dict(kind="CHECK_FAILED", scope={}),
                     dict(next_actions=("run_arbitrary_command",)),
                     dict(freshness="STALE"), dict(finality="PENDING_USAGE"),
                     dict(evidence_id=None), dict(check_status="SUCCEEDED"),
                     dict(version=True), dict(round=0), dict(residual="x" * 65),
                     dict(round=1.0)):
        with pytest.raises(ValidationError):
            dto.RepairFeedbackPromptV1.model_validate({**good, **mutation})


# --- Review round 1 guard tests (MED-3/4/5, LOW-7/9) -------------------------------


def test_review_med4_reuse_requeries_and_stale_stops():
    """REUSE is gated on the fact still being CURRENT; a moved fact stops."""
    dto = consumer_dto()
    core = FakeFeedbackCore({"checked-1": receipt_for(evidence_id="checked-1")})
    engine = consumer(core)
    prompts = {"k1": dict(evidence_id="checked-1", signature="s", round=1)}
    decision = engine.consider(evidence_id="checked-1", prompts=prompts, notes={})
    assert decision.action == "REUSE"
    core.receipts["checked-1"] = receipt_for(evidence_id="checked-1", freshness="STALE")
    decision = engine.consider(evidence_id="checked-1", prompts=prompts, notes={})
    assert decision.action == "STOP" and decision.reason == "REPAIR_FEEDBACK_STALE"


def test_review_med4_reuse_requery_unavailable_stops_named():
    dto = consumer_dto()
    class Broken:
        def read_native_check_feedback_v1(self, *, evidence_id):
            raise RuntimeError("core down")
    engine = consumer(Broken())
    prompts = {"k1": dict(evidence_id="checked-1", signature="s", round=1)}
    decision = engine.consider(evidence_id="checked-1", prompts=prompts, notes={})
    assert decision.action == "STOP" and decision.reason == "REPAIR_FEEDBACK_RECHECK_UNAVAILABLE"


def test_review_low7_empty_scope_stops_instead_of_empty_suggestion():
    dto = consumer_dto()
    engine = consumer(FakeFeedbackCore({}))
    snapshot = SimpleNamespace(allowed_paths=(), must_not_modify=())
    decision = engine.consider_refusal(classification="NOT_STARTED", refusal_reason="declined",
                                       scope_snapshot=snapshot, prompts={}, notes={})
    assert decision.action == "STOP" and decision.reason == "REPAIR_REFUSAL_NO_SCOPE"


def test_review_low9_repeating_refusal_reaches_the_named_threshold():
    dto = consumer_dto()
    engine = consumer(FakeFeedbackCore({}), repeat_threshold=2)
    snapshot = SimpleNamespace(allowed_paths=("src/",), must_not_modify=())
    from zonghe_runtime.runtime.repair_feedback_consumer import sha256_canonical
    identity = sha256_canonical(dict(kind="REFUSAL_NOT_STARTED", refusal_reason="declined",
                                     allowed_paths=["src/"], must_not_modify=[]))
    prompts = {"k1": dict(signature=identity, round=1)}
    decision = engine.consider_refusal(classification="NOT_STARTED", refusal_reason="declined",
                                       scope_snapshot=snapshot, prompts=prompts, notes={})
    assert decision.action == "REUSE"
    prompts["k2"] = dict(signature=identity, round=2)
    decision = engine.consider_refusal(classification="NOT_STARTED", refusal_reason="declined",
                                       scope_snapshot=snapshot, prompts=prompts, notes={})
    assert decision.action == "STOP" and decision.reason == "REPAIR_REPEAT_SIGNATURE_NO_NEW_EVIDENCE"


def test_review_med5_elapsed_time_bound_stops(tmp_path):
    """A durable repair fact older than 600s stops the repair phase (MED-5)."""
    value = repair_host_files(tmp_path)
    counters = Counters()
    transport = Transport([chat_reply(), chat_reply(calls=(), text="done")])
    adapter = build_adapter(provider_config(), transport, counters)
    session = make_session(adapter, value["workspace"], value["host"], value["profile"], tmp_path)
    calls = []
    original = session.core.read_native_check_feedback_v1
    def counting(*, evidence_id):
        calls.append(evidence_id); return original(evidence_id=evidence_id)
    session.core.read_native_check_feedback_v1 = counting
    session._last_verification_state = dict(state="EVIDENCE_RECORDED", checks=[
        dict(state="EVIDENCE_RECORDED", evidence_id="checked-old", satisfied=False)])
    try:
        session.open(spec_ref="T-G01-C2T4", idempotency_key="g01-consumer-med5")
        # Seed a repair fact dated 601s ago in the durable log.
        fact = dict(event="NATIVE_REPAIR_FEEDBACK", version=1,
                    kind="CHECK_FAILED", evidence_id="checked-old", check_id="synthetic-check",
                    result=dict(status="FAILED", exit_code=1, reason="old"), round=1,
                    signature="old-sig", feedback_key="checked-old")
        from zonghe_runtime.runtime.log import Actor, RuntimeEventKind
        import time as _time
        session._log.append(actor=Actor.RUNTIME, kind=RuntimeEventKind.OBSERVATION_RECORDED,
                            authority_epoch=session._epoch, wall_time=_time.time() - 601,
                            detail=json.dumps(fact))
        result = session.execute_loop()
        assert result.termination_reason == "REPAIR_FEEDBACK_TIME_LIMIT", result.termination_reason
        assert calls == [], "the time limit must stop before any new Core feedback query"
    finally:
        session.close()
