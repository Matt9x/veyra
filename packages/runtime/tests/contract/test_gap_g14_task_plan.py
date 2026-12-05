"""G14 RED matrix: the bounded `update_plan` tool and the Native v2 convergence description.

Every fixture is synthetic: no real profile, credential, private data, model service or GUI is
read. Session-level controls use the same real local 0.5 Core subprocess as the other Native
contract tests, on a disposable offline admission (`offline_disposable_v05`), and they are
serial (one Core window at a time).

The seam (``runtime/task_plan.py``) is the deliverable, so every test resolves it lazily through
:func:`seam`; before the seam exists the failure is a labelled seam-absent assertion rather than
an accidental collection error. Session tests that need the Host gate write the sidecar beside
``host.json`` (``task-plan.json``), so no Core HostConfig field is added and no frozen provider
projection moves.

P1 contract        caps, closed vocabularies, duplicate ids, unknown/self/cyclic dependencies
P2 no authority    a DONE declaration cannot write Task DONE, budget, turns or permission
P3 version         stale expected_version refuses; two same-version updates -> exactly one accepted
P4 durability      one event per accepted update; replay/restart render the same plan once
P5 corrections     omitted steps are retained with SUPERSEDED; version increments
P6 no progress     repeated identical updates and a stale plan stop with named reasons
P7 description     the stale single-step/Scheduler prose is gone; context.py is docstring-only
"""

from __future__ import annotations

import ast
import hashlib
import io
import json
import pathlib
import tokenize

import pytest

from test_upg1_session_v05_composition import CORE, RUNTIME, bounds, native_files
from test_upg2_native_model_v2 import Transport, reply

from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
from zonghe_runtime.runtime.scheduler import StepKind

ROOT = pathlib.Path(__file__).resolve().parents[2]
RUNTIME_SRC = ROOT / "src" / "zonghe_runtime" / "runtime"
CONTEXT = RUNTIME_SRC / "context.py"
LOOP = RUNTIME_SRC / "loop.py"

#: P7 pins, measured on the PREIMAGE tree before any edit (execution-R0/pin-preimage.json).
#: The first pin drops docstrings but keeps every string constant, so it moves only if code or a
#: string literal changed -- comments are not in the AST at all. The two frame pins prove the
#: rendered bytes did not move either.
CONTEXT_EXECUTABLE_AST_SHA256 = "f1aaeca781bb513f4125de4893cff028c775d1a6ea32e97e5543ee364adae00a"
CONTEXT_FRAME_PREFIX_HASH = "c202118a10bd1d30"
CONTEXT_FRAME_TEXT_SHA256 = "6e79c93622f35406e0e3a66a819ed9c3878dd8b7148c32a1eb49b6a447bede4a"


# ======================================================================================
# The seam
# ======================================================================================

NAMES = (
    "TASK_PLAN_TOOL_ID", "PLAN_EVENT", "PLAN_STATUSES", "MAX_PLAN_ITEMS",
    "MAX_ID_BYTES", "MAX_DESCRIPTION_BYTES", "MAX_EVIDENCE_REFS", "MAX_REF_BYTES",
    "MAX_PLAN_BYTES", "TaskPlanConfig", "TaskPlanConfigRefused", "task_plan_descriptor",
    "TaskPlanRefused", "parse_update", "apply_update", "PlanUpdateResult",
    "TaskPlanV1", "TaskPlanStepV1", "replay_plan", "PlanReplay", "render_plan",
    "plan_event_payload", "accepted_ack", "refused_ack", "canonical_json",
)


def seam():
    try:
        from zonghe_runtime.runtime import task_plan
    except ImportError as exc:  # pragma: no cover - RED phase marker only
        raise AssertionError(
            "G14 SEAM ABSENT: runtime/task_plan.py is not implemented yet"
        ) from exc
    missing = [name for name in NAMES if not hasattr(task_plan, name)]
    assert not missing, "G14 SEAM INCOMPLETE: task_plan is missing " + ", ".join(missing)
    return task_plan


def plan_args(expected, steps, *, supersede=None):
    value = {"expected_version": expected, "steps": steps}
    if supersede is not None:
        value["supersede_omitted"] = supersede
    return value


def step(step_id, *, description=None, status="PENDING", depends_on=(), evidence_refs=()):
    return {
        "step_id": step_id,
        "description": description if description is not None else f"work on {step_id}",
        "status": status,
        "depends_on": list(depends_on),
        "evidence_refs": list(evidence_refs),
    }


def apply(module, raw, *, current=None, association_id="", turn=1):
    update = module.parse_update(raw)
    return module.apply_update(
        current=current, update=update, association_id=association_id, turn=turn
    )


def plan_event(module, plan, *, batch_id="b1", call_id="c1"):
    payload = {"event": module.PLAN_EVENT}
    payload.update(module.plan_event_payload(plan, batch_id=batch_id, call_id=call_id))
    return module.canonical_json(payload)


def append_plan(log, module, plan, *, batch_id="b1", call_id="c1"):
    from zonghe_runtime.runtime.log import Actor, RuntimeEventKind

    return log.append(
        actor=Actor.MODEL, kind=RuntimeEventKind.OBSERVATION_RECORDED,
        authority_epoch=0, wall_time=0.0,
        detail=plan_event(module, plan, batch_id=batch_id, call_id=call_id),
    )


def plan_events(log):
    found = []
    for chained in log.entries:
        try:
            item = json.loads(chained.entry.detail)
        except (ValueError, TypeError):
            continue
        if isinstance(item, dict) and item.get("event") == "MODEL_V2_TASK_PLAN":
            found.append(item)
    return found


def tool_results(log, *, call_id=None):
    found = []
    for chained in log.entries:
        try:
            item = json.loads(chained.entry.detail)
        except (ValueError, TypeError):
            continue
        if isinstance(item, dict) and item.get("event") == "MODEL_V2_TOOL_RESULT":
            if call_id is None or item.get("call_id") == call_id:
                found.append(item)
    return found


# ======================================================================================
# P1 -- the contract: caps and closed vocabularies
# ======================================================================================


def test_first_plan_is_accepted_and_versioned_from_zero():
    module = seam()
    outcome = apply(module, plan_args(0, [step("s1"), step("s2")]))
    assert outcome.accepted and outcome.refusal is None
    assert outcome.plan.version == 1
    assert [s.step_id for s in outcome.plan.steps] == ["s1", "s2"]
    assert outcome.plan.fingerprint and len(outcome.plan.fingerprint) == 64


def test_too_many_steps_is_a_named_refusal_not_a_truncation():
    module = seam()
    too_many = [step(f"s{i}") for i in range(module.MAX_PLAN_ITEMS + 1)]
    with pytest.raises(module.TaskPlanRefused) as caught:
        module.parse_update(plan_args(0, too_many))
    assert caught.value.code == "PLAN_TOO_MANY_STEPS"


def test_step_id_is_bounded_and_has_no_control_characters():
    module = seam()
    for bad in ("", "has space", "tab\there", "x" * (module.MAX_ID_BYTES + 1), "ctl\x01"):
        with pytest.raises(module.TaskPlanRefused) as caught:
            module.parse_update(plan_args(0, [step(bad)]))
        assert caught.value.code == "PLAN_STEP_ID_INVALID"


def test_duplicate_step_id_is_refused():
    module = seam()
    outcome = apply(module, plan_args(0, [step("s1"), step("s1")]))
    assert not outcome.accepted and outcome.refusal == "PLAN_DUPLICATE_STEP_ID"


def test_unknown_status_is_refused_by_the_closed_vocabulary():
    module = seam()
    assert set(module.PLAN_STATUSES) == {
        "PENDING", "IN_PROGRESS", "DONE", "BLOCKED", "SUPERSEDED"
    }
    with pytest.raises(module.TaskPlanRefused) as caught:
        module.parse_update(plan_args(0, [step("s1", status="FINISHED")]))
    assert caught.value.code == "PLAN_UNKNOWN_STATUS"


def test_unknown_dependency_is_refused():
    module = seam()
    outcome = apply(module, plan_args(0, [step("s1", depends_on=["ghost"])]))
    assert not outcome.accepted and outcome.refusal == "PLAN_UNKNOWN_DEPENDENCY"


def test_self_dependency_is_refused():
    module = seam()
    outcome = apply(module, plan_args(0, [step("s1", depends_on=["s1"])]))
    assert not outcome.accepted and outcome.refusal == "PLAN_SELF_DEPENDENCY"


def test_duplicate_dependency_is_refused():
    module = seam()
    outcome = apply(module, plan_args(0, [
        step("s1"), step("s2", depends_on=["s1", "s1"]),
    ]))
    assert not outcome.accepted and outcome.refusal == "PLAN_DUPLICATE_DEPENDENCY"


def test_dependency_cycle_is_refused():
    module = seam()
    outcome = apply(module, plan_args(0, [
        step("s1", depends_on=["s2"]), step("s2", depends_on=["s1"]),
    ]))
    assert not outcome.accepted and outcome.refusal == "PLAN_DEPENDENCY_CYCLE"


def test_description_and_reference_caps_refuse_rather_than_truncate():
    module = seam()
    with pytest.raises(module.TaskPlanRefused) as caught:
        module.parse_update(plan_args(0, [
            step("s1", description="x" * (module.MAX_DESCRIPTION_BYTES + 1)),
        ]))
    assert caught.value.code == "PLAN_DESCRIPTION_TOO_LONG"
    with pytest.raises(module.TaskPlanRefused) as caught:
        module.parse_update(plan_args(0, [
            step("s1", evidence_refs=["r"] * (module.MAX_EVIDENCE_REFS + 1)),
        ]))
    assert caught.value.code == "PLAN_TOO_MANY_REFS"
    with pytest.raises(module.TaskPlanRefused) as caught:
        module.parse_update(plan_args(0, [
            step("s1", evidence_refs=["r" * (module.MAX_REF_BYTES + 1)]),
        ]))
    assert caught.value.code == "PLAN_REF_INVALID"  # review LOW-1: invalid identifier, not truncation


def test_total_plan_bytes_are_capped():
    module = seam()
    big = [
        step(f"s{i}", description="d" * module.MAX_DESCRIPTION_BYTES,
             evidence_refs=["r" * module.MAX_REF_BYTES] * module.MAX_EVIDENCE_REFS)
        for i in range(module.MAX_PLAN_ITEMS)
    ]
    outcome = apply(module, plan_args(0, big))
    assert not outcome.accepted and outcome.refusal == "PLAN_TOO_LARGE"


def test_done_requires_at_least_one_bounded_evidence_reference():
    module = seam()
    outcome = apply(module, plan_args(0, [step("s1", status="DONE")]))
    assert not outcome.accepted and outcome.refusal == "PLAN_DONE_REQUIRES_EVIDENCE"


def test_the_arguments_are_a_strict_dto_with_no_authority_surface():
    module = seam()
    fields = set(module.TaskPlanUpdateFields()) if hasattr(module, "TaskPlanUpdateFields") else None
    # The DTO itself: no budget, turn, permission or acceptance field exists to send.
    for forbidden in ("budget", "turns", "max_turns", "permission", "accept",
                      "acceptance", "task_done", "grant"):
        with pytest.raises(module.TaskPlanRefused) as caught:
            module.parse_update({**plan_args(0, [step("s1")]), forbidden: 1})
        assert caught.value.code == "PLAN_ARGUMENT_UNKNOWN"
    if fields is not None:
        assert fields == {"expected_version", "steps", "supersede_omitted"}


def test_missing_or_mistyped_arguments_are_named_refusals():
    module = seam()
    with pytest.raises(module.TaskPlanRefused) as caught:
        module.parse_update({"steps": [step("s1")]})
    assert caught.value.code == "PLAN_ARGUMENT_MISSING"
    with pytest.raises(module.TaskPlanRefused) as caught:
        module.parse_update({"expected_version": True, "steps": [step("s1")]})
    assert caught.value.code == "PLAN_ARGUMENTS_INVALID"
    with pytest.raises(module.TaskPlanRefused) as caught:
        module.parse_update({"expected_version": 0, "steps": "not-a-list"})
    assert caught.value.code == "PLAN_STEPS_INVALID"


# ======================================================================================
# P2 -- no authority
# ======================================================================================


def test_the_plan_model_carries_no_authority_field():
    module = seam()
    assert set(module.TaskPlanV1.model_fields) == {
        "version", "steps", "association_id", "turn", "superseded_step_ids", "fingerprint",
    }
    assert set(module.TaskPlanStepV1.model_fields) == {
        "step_id", "description", "status", "depends_on", "evidence_refs",
    }


def make_session(tmp_path, transport, *, model=None, tool_bounds=None, requests=20,
                 reuse_host=False, admitted=False):
    from zonghe_runtime.runtime.native_model import NativeModelAdapter
    from zonghe_runtime.runtime.providers import ProviderSpec, RateLimitProfile
    from zonghe_runtime.runtime.session import RuntimeSession

    if reuse_host:
        # A restart binds the SAME host.json and workspace the first session used.
        ws = tmp_path / "workspace"
        host = tmp_path / "host.json"
        profile = tmp_path / "profile.json"
    else:
        ws, host, profile = native_files(tmp_path)
        (ws / "one.txt").write_text("one", encoding="utf-8")
        (ws / "two.txt").write_text("two", encoding="utf-8")
    if admitted:
        # A finish proposal reaches Core acceptance only on a drafted v3 admission with an
        # artifact root; the same fixture shape test_upg2_native_model_v2 uses. The shared
        # native_files host config is a pre-admission one, so Core refuses propose_finish
        # with ARTIFACT_ROOT_REQUIRED before any verdict can exist.
        value = json.loads(host.read_text(encoding="utf-8"))
        value.pop("spec_ref", None)
        value["artifact_root"] = str(tmp_path / "state" / "artifacts")
        (tmp_path / "state" / "artifacts").mkdir(parents=True, exist_ok=True)
        value["draft"] = dict(
            draft_id="g14-explicit-v3-fixture", schema_version=3,
            user_intent="Read the two notes",
            request=dict(value="Read the two notes", origin="user",
                         source_text="Read the two notes"),
            repo_root=str(ws),
            success_conditions=[dict(
                value=dict(criterion_id="review", description="Owner reviews the output",
                           evidence_method="human_review"),
                origin="trusted_template", source_text="explicit human fixture")],
            allowed_paths=[dict(value=".", origin="trusted_template",
                                source_text="fixture workspace")],
            verification_plan=[], supersedes_revision=None)
        host.write_text(json.dumps(value), encoding="utf-8")
    if model is None:
        spec = ProviderSpec(provider_id="native-v2", model="offline",
                            base_url="https://example.invalid/v1", api_key_env="UNUSED",
                            rate_limit=RateLimitProfile(max_retries=0))
        model = NativeModelAdapter(spec, protocol="chat_completions", transport=transport,
                                   credential_resolver=lambda _spec: "")
    return RuntimeSession(
        core_root=CORE, runtime_root=RUNTIME, workspace=ws, meta_root=tmp_path / "meta",
        run_home=tmp_path / "state", native_host_config=host,
        tool_call_bounds=tool_bounds or bounds(),
        model_request_bounds=ResourceBounds(requests=1, tool_calls=0, tokens=50,
                                            output_bytes=8192, wall_seconds=30),
        model=model, permission_profile=profile, use_workspace_catalogue=True,
    )


def plan_sidecar(tmp_path, **policy):
    value = {"enabled": True, "repeat_limit": 2, "no_progress_turns": 6}
    value.update(policy)
    (tmp_path / "task-plan.json").write_text(json.dumps(value), encoding="utf-8")


def test_a_done_declaration_writes_no_acceptance_and_charges_no_tool_call(tmp_path, monkeypatch):
    seam()
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    plan_sidecar(tmp_path)
    transport = Transport([
        reply("chat_completions", text="planning", calls=((
            "update_plan",
            plan_args(0, [step("s1", status="DONE", evidence_refs=["evidence:note-1"])]),
        ),)),
        reply("chat_completions", text="done"),
    ])
    session = make_session(tmp_path, transport)
    authorized, proposed = [], []
    original_authorize = session.core.authorize_action
    original_finish = session.core.propose_finish
    session.core.authorize_action = lambda *a, **k: (
        authorized.append(1), original_authorize(*a, **k))[1]
    session.core.propose_finish = lambda *a, **k: (
        proposed.append(1), original_finish(*a, **k))[1]
    try:
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="g14-no-authority")
        result = session.execute_loop()
        assert result.termination_reason == "RESPONSE_ENDED"
        assert result.core_decision is None
        assert session.last_run_snapshot.core_verdict is None
        assert session.last_run_snapshot.acceptance_kind is None
        assert session.last_run_snapshot.criterion_acceptance == ()
        assert authorized == [] and proposed == [], (
            "update_plan reached Core authorization or a completion proposal"
        )
        occupied = session.core.budget_view()["occupied"]
        assert occupied["tool_calls"] == 0, "update_plan dispatched a tool"
        assert occupied["requests"] == 2, "the model turn was charged exactly as before"
        events = plan_events(session.log)
        assert len(events) == 1
        plan = events[0]["plan"]
        assert plan["steps"][0]["status"] == "DONE", (
            "the DONE declaration is echoed in the plan projection, and nowhere else"
        )
    finally:
        session.close()


def test_the_plan_is_untrusted_z3_material_not_authority(tmp_path, monkeypatch):
    seam()
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    plan_sidecar(tmp_path)
    transport = Transport([
        reply("chat_completions", text="planning", calls=((
            "update_plan", plan_args(0, [step("s1")]),
        ),)),
        reply("chat_completions", text="done"),
    ])
    session = make_session(tmp_path, transport)
    try:
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="g14-untrusted")
        session.execute_loop()
        loop = session._last_loop
        material = loop._plan_material(session.log)
        assert len(material) == 1
        assert material[0].kind.value == "OBSERVATION", (
            "the plan must land in Z3 as OBSERVED_UNTRUSTED; a trusted kind would make the "
            "model's own declaration an authority"
        )
        assert material[0].key == "task-plan:v1"
        assert material[0].text.startswith("task plan v1")
        # The frame the model actually received on the turn AFTER the update (the plan is
        # committed before that turn's frame is compiled, so it is visible there).
        from zonghe_runtime.runtime.context import ContextEpoch, compile_context
        from zonghe_runtime.runtime.frontier import derive_frontier
        frontier = derive_frontier(log=session.log, core_view=None, authority=None,
                                   authoritative_epoch=session._epoch)
        frame = compile_context(task=None, frontier=frontier, scheduled_step=StepKind.EXECUTE,
                                motivated_by=None, epoch=ContextEpoch(),
                                material=loop._working_material(session.log))
        assert material[0].text in frame.text
        z3 = [zone for zone in frame.zones if zone.zone.value == "Z3"][0]
        assert '"trust":"OBSERVED_UNTRUSTED"' in z3.text
        assert "task plan v1" in z3.text
    finally:
        session.close()


def test_a_done_plan_does_not_skip_the_acceptance_path(tmp_path, monkeypatch):
    """G14.3's second half: a step marked DONE cannot be used to skip acceptance."""
    seam()
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    plan_sidecar(tmp_path, no_progress_turns=20)
    transport = Transport([
        reply("chat_completions", text="planning", calls=((
            "update_plan",
            plan_args(0, [step("s1", status="DONE", evidence_refs=["evidence:note-1"])]),
        ),)),
        # The model then states it is done. Core must still decide -- the plan cannot stand
        # in for a finish proposal, and no acceptance fact exists unless Core writes one.
        reply("chat_completions", text="all steps done", calls=(
            ("propose_finish", {"rationale": "the plan says every step is DONE"}),
        )),
    ])
    session = make_session(tmp_path, transport, admitted=True)
    try:
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="g14-done-not-acceptance")
        result = session.execute_loop()
        assert result.termination_reason == "CORE_FINISH_PROPOSAL"
        assert result.outcome.value == "CORE_DECIDED"
        assert not result.core_accepted, (
            "a DONE plan step was read as acceptance; only Core may accept"
        )
        snapshot = session.last_run_snapshot
        # Core decided, and it authored the acceptance shape itself. Every criterion is still
        # PENDING: the plan's DONE confirmed nothing, so it cannot stand in for acceptance.
        assert snapshot.core_verdict is not None
        assert snapshot.acceptance_kind is not None, (
            "the acceptance kind must be Core's own, never absent because the plan was read "
            "as the acceptance"
        )
        assert [item["state"] for item in snapshot.criterion_acceptance] == ["PENDING"], (
            "the plan's DONE confirmed a criterion; only Core evidence may"
        )
        # And the declaration itself is still exactly what the model said, nowhere stronger.
        plan = plan_events(session.log)[0]["plan"]
        assert [step["status"] for step in plan["steps"]] == ["DONE"]
    finally:
        session.close()


def test_without_the_host_sidecar_the_tool_is_not_offered_and_nothing_is_written(tmp_path, monkeypatch):
    """Default OFF: the catalog's hidden declaration stays hidden and no event appears."""
    seam()
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    transport = Transport([reply("chat_completions", text="plain")])
    session = make_session(tmp_path, transport)
    try:
        assert session._task_plan_descriptor is None
        assert session._task_plan_config is None
        manifest = session.model_manifest()
        assert manifest.get("update_plan") is not None
        assert not manifest.get("update_plan").callable_now
        offered = {entry["name"] for entry in manifest.model_schema()}
        assert "update_plan" not in offered
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="g14-plan-off")
        result = session.execute_loop()
        assert result.termination_reason == "RESPONSE_ENDED"
        assert plan_events(session.log) == []
        assert session._last_loop.task_plan is None
        assert session._last_loop._plan_material(session.log) == []
    finally:
        session.close()


# ======================================================================================
# P3 -- optimistic version
# ======================================================================================


def test_stale_expected_version_refuses_and_writes_nothing():
    module = seam()
    first = apply(module, plan_args(0, [step("s1")]))
    stale = apply(module, plan_args(0, [step("s2")]), current=first.plan, turn=2)
    assert not stale.accepted and stale.refusal == "PLAN_VERSION_CONFLICT"
    assert stale.version == 1, "a refusal reports the current version and never advances it"


def test_two_same_version_updates_in_one_batch_accept_exactly_one(tmp_path, monkeypatch):
    seam()
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    plan_sidecar(tmp_path)
    transport = Transport([
        reply("chat_completions", text="planning", calls=(
            ("update_plan", plan_args(0, [step("s1")])),
            ("update_plan", plan_args(0, [step("s2")])),
        )),
        reply("chat_completions", text="done"),
    ])
    session = make_session(tmp_path, transport)
    try:
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="g14-double-update")
        result = session.execute_loop()
        assert result.termination_reason == "RESPONSE_ENDED"
        events = plan_events(session.log)
        assert len(events) == 1, "exactly one accepted update wrote one durable event"
        assert events[0]["plan"]["version"] == 1
        acks = [json.loads(item["content"]) for item in tool_results(session.log)]
        assert [a["status"] for a in acks] == ["ACCEPTED", "REFUSED"]
        assert acks[1]["reason"] == "PLAN_VERSION_CONFLICT"
        assert acks[1]["version"] == 1
    finally:
        session.close()


# ======================================================================================
# P4 -- durability, replay and restart
# ======================================================================================


def test_replay_rebuilds_the_current_plan_and_refuses_a_duplicate_event():
    module = seam()
    from zonghe_runtime.runtime.log import ExecutionLog

    log = ExecutionLog(run_id="g14-replay", start_wall_time=0.0)
    first = apply(module, plan_args(0, [step("s1")]))
    append_plan(log, module, first.plan, batch_id="b1", call_id="c1")
    replay = module.replay_plan(log.entries)
    assert replay.conflict is None
    assert replay.current.version == 1
    assert replay.by_call[("b1", "c1")].version == 1
    append_plan(log, module, first.plan, batch_id="b1", call_id="c1")
    replay = module.replay_plan(log.entries)
    assert replay.conflict == "TASK_PLAN_LOG_DUPLICATE_EVENT"


def test_a_non_monotonic_plan_version_is_a_named_log_conflict():
    module = seam()
    from zonghe_runtime.runtime.log import ExecutionLog

    log = ExecutionLog(run_id="g14-nonmonotonic", start_wall_time=0.0)
    first = apply(module, plan_args(0, [step("s1")]))
    second = apply(module, plan_args(1, [step("s1")]), current=first.plan, turn=2)
    append_plan(log, module, second.plan, batch_id="b2", call_id="c2")
    append_plan(log, module, first.plan, batch_id="b3", call_id="c3")
    assert module.replay_plan(log.entries).conflict == "TASK_PLAN_LOG_CONFLICT"


def z3_plan_texts(context_text):
    """The plan material a frame carries, parsed out of the Z3 body. Never a substring guess."""
    plan_texts = []
    for line in context_text.splitlines():
        if not line.startswith("<Z3:"):
            continue
        body = json.loads(line.split("> ", 1)[1])
        for item in body["items"]:
            if item["key"].startswith("task-plan:v"):
                plan_texts.append(item["text"])
    return plan_texts


def test_restart_renders_the_same_plan_exactly_once(tmp_path, monkeypatch):
    seam()
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    plan_sidecar(tmp_path, no_progress_turns=20)
    steps = [step("s1", status="IN_PROGRESS"), step("s2", depends_on=["s1"])]
    first_transport = Transport([
        reply("chat_completions", text="planning", calls=(("update_plan", plan_args(0, steps)),)),
        reply("chat_completions", text="", calls=(("request_input", {"question": "continue?"}),)),
    ])
    first = make_session(tmp_path, first_transport)
    try:
        first.open(spec_ref="T-NATIVE-SESSION", idempotency_key="g14-restart")
        result = first.execute_loop()
        assert result.termination_reason == "continue?"
        question_id = first.last_run_snapshot.question_id
        assert question_id
        # The turn AFTER the update is the one whose frame can carry it: read the wire body
        # the adapter actually sent, so this is the model-visible bytes, not a re-render.
        second_request = json.loads(first_transport.requests[1].body)
        context_text = second_request["messages"][-1]["content"]
        plan_texts = z3_plan_texts(context_text)
        assert len(plan_texts) == 1, "the frame carries the plan exactly once"
        first_plan_text = plan_texts[0]
        first_events = len(plan_events(first.log))
        assert first_events == 1
    finally:
        first.close()
    second_transport = Transport([reply("chat_completions", text="after restart")])
    second = make_session(tmp_path, second_transport, reuse_host=True)
    try:
        second.open(spec_ref="T-NATIVE-SESSION", idempotency_key="g14-restart")
        second.inbox_service.submit(request_id="answer-1", kind="answer",
                                    content="yes", payload={"question_id": question_id})
        result = second.execute_loop()
        assert result.termination_reason == "RESPONSE_ENDED"
        body = json.loads(second_transport.requests[0].body)
        context_text = body["messages"][-1]["content"]
        matches = z3_plan_texts(context_text)
        assert matches == [first_plan_text], (
            "a restart must render the SAME plan once: no duplicate event, no re-injection"
        )
        assert len(plan_events(second.log)) == 1, "a restart wrote a second plan event"
        assert len(second._last_loop._plan_material(second.log)) == 1
    finally:
        second.close()


# ======================================================================================
# P5 -- corrections
# ======================================================================================


def test_a_correction_retains_omitted_steps_as_superseded_and_bumps_the_version():
    module = seam()
    first = apply(module, plan_args(0, [step("a"), step("b")]))
    corrected = apply(module, plan_args(1, [
        step("a", status="DONE", evidence_refs=["evidence:a"]),
        step("c"),
    ], supersede=True), current=first.plan, turn=2)
    assert corrected.accepted
    assert corrected.plan.version == 2
    assert [s.step_id for s in corrected.plan.steps] == ["a", "c", "b"], (
        "old steps keep their ids; a correction may not silently erase them"
    )
    statuses = {s.step_id: s.status for s in corrected.plan.steps}
    assert statuses == {"a": "DONE", "c": "PENDING", "b": "SUPERSEDED"}
    assert corrected.plan.superseded_step_ids == ["b"]


def test_omitting_a_step_without_declaring_a_correction_is_refused():
    module = seam()
    first = apply(module, plan_args(0, [step("a"), step("b")]))
    outcome = apply(module, plan_args(1, [step("a")]), current=first.plan, turn=2)
    assert not outcome.accepted and outcome.refusal == "PLAN_STEP_MISSING"
    assert outcome.version == 1


def test_an_explicit_superseded_status_is_accepted_and_kept():
    module = seam()
    first = apply(module, plan_args(0, [step("a"), step("b")]))
    outcome = apply(module, plan_args(1, [step("a"), step("b", status="SUPERSEDED")]),
                    current=first.plan, turn=2)
    assert outcome.accepted and outcome.plan.version == 2
    assert {s.step_id: s.status for s in outcome.plan.steps}["b"] == "SUPERSEDED"


# ======================================================================================
# P6 -- no-progress policy
# ======================================================================================


def test_replay_counts_consecutive_identical_updates():
    module = seam()
    from zonghe_runtime.runtime.log import ExecutionLog

    log = ExecutionLog(run_id="g14-repeat", start_wall_time=0.0)
    steps = [step("s1")]
    plan = None
    for index in range(3):
        outcome = apply(module, plan_args(index, steps), current=plan, turn=index + 1)
        plan = outcome.plan
        append_plan(log, module, plan, batch_id=f"b{index}", call_id=f"c{index}")
    replay = module.replay_plan(log.entries)
    assert replay.identical_updates == 3
    assert replay.repeated_identical == 2
    assert replay.last_turn == 3


def test_repeated_identical_updates_stop_with_a_named_reason(tmp_path, monkeypatch):
    seam()
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    plan_sidecar(tmp_path, repeat_limit=2, no_progress_turns=20)
    steps = [step("s1")]
    transport = Transport([
        reply("chat_completions", text="plan", calls=(("update_plan", plan_args(0, steps)),)),
        reply("chat_completions", text="plan", calls=(("update_plan", plan_args(1, steps)),)),
        reply("chat_completions", text="plan", calls=(("update_plan", plan_args(2, steps)),)),
    ])
    session = make_session(tmp_path, transport)
    try:
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="g14-repeat-stop")
        result = session.execute_loop()
        assert result.termination_reason == "PLAN_NO_PROGRESS_REPEATED_UPDATE"
        assert len(transport.requests) == 3
        assert len(plan_events(session.log)) == 3
    finally:
        session.close()


def test_a_plan_with_no_progress_across_turns_stops_with_a_named_reason(tmp_path, monkeypatch):
    seam()
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    plan_sidecar(tmp_path, repeat_limit=5, no_progress_turns=2)
    transport = Transport([
        reply("chat_completions", text="plan", calls=(("update_plan", plan_args(0, [step("s1")])),)),
        reply("chat_completions", text="read", calls=(("read_file", {"path": "one.txt"}),)),
        reply("chat_completions", text="read", calls=(("read_file", {"path": "two.txt"}),)),
    ])
    session = make_session(tmp_path, transport)
    try:
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="g14-stale-plan")
        result = session.execute_loop()
        assert result.termination_reason == "PLAN_NO_PROGRESS_TURN_LIMIT"
        assert len(transport.requests) == 3
    finally:
        session.close()


def test_the_host_sidecar_is_strict_and_defaults_off(tmp_path):
    seam()
    from zonghe_runtime.runtime.task_plan import TaskPlanConfig, TaskPlanConfigRefused

    assert TaskPlanConfig.from_host_file(tmp_path / "host.json").enabled is False
    (tmp_path / "task-plan.json").write_text(json.dumps({"enabled": "yes"}), encoding="utf-8")
    with pytest.raises(TaskPlanConfigRefused):
        TaskPlanConfig.from_host_file(tmp_path / "host.json")
    (tmp_path / "task-plan.json").write_text(
        json.dumps({"enabled": True, "unexpected": 1}), encoding="utf-8")
    with pytest.raises(TaskPlanConfigRefused):
        TaskPlanConfig.from_host_file(tmp_path / "host.json")
    (tmp_path / "task-plan.json").write_text(
        json.dumps({"enabled": True, "no_progress_turns": 0}), encoding="utf-8")
    with pytest.raises(TaskPlanConfigRefused):
        TaskPlanConfig.from_host_file(tmp_path / "host.json")


# ======================================================================================
# Parent / child association
# ======================================================================================


def test_a_parent_plan_records_the_active_child_association_and_ignores_the_child_plan():
    module = seam()
    from zonghe_runtime.runtime.log import Actor, ExecutionLog, RuntimeEventKind

    parent_log = ExecutionLog(run_id="g14-parent", start_wall_time=0.0)
    parent_log.append(actor=Actor.RUNTIME, kind=RuntimeEventKind.DELEGATION_STARTED,
                      authority_epoch=0, wall_time=0.0,
                      detail="delegation=d-child-1 parent_run=g14-parent child_run=g14-child")
    outcome = apply(module, plan_args(0, [step("p1")]), association_id="d-child-1", turn=1)
    append_plan(parent_log, module, outcome.plan, batch_id="pb", call_id="pc")
    child_log = ExecutionLog(run_id="g14-child", start_wall_time=0.0)
    child = apply(module, plan_args(0, [step("c1")]), association_id="d-child-1", turn=1)
    append_plan(child_log, module, child.plan, batch_id="cb", call_id="cc")
    parent = module.replay_plan(parent_log.entries)
    child_replay = module.replay_plan(child_log.entries)
    assert parent.current.version == 1
    assert parent.current.association_id == "d-child-1"
    assert child_replay.current.version == 1
    assert module.render_plan(parent.current) != module.render_plan(child_replay.current)
    assert module.render_plan(parent.current).startswith("task plan v1")


# ======================================================================================
# P7 -- the Native v2 convergence description
# ======================================================================================

STALE_DOCSTRING_PHRASES = (
    "Exactly one step is served per turn",
    "Do not plan several",
    "The Scheduler chooses the step kind for this turn",
    "no list, no plan, no batching",
    "the Scheduler as the only counter-driven termination site",
)


def _docstrings_and_comments(path):
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source)
    pieces = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            doc = ast.get_docstring(node, clean=False)
            if doc:
                pieces.append(doc)
    for token in tokenize.generate_tokens(io.StringIO(source).readline):
        if token.type == tokenize.COMMENT:
            pieces.append(token.string)
    return "\n".join(pieces)


def test_the_stale_single_step_prose_is_gone_from_docstrings_and_comments():
    seam()
    for path in (CONTEXT, LOOP):
        text = _docstrings_and_comments(path)
        for phrase in STALE_DOCSTRING_PHRASES:
            assert phrase not in text, (
                f"{path.name} still describes the v1 single-step Scheduler loop as the loop: "
                f"{phrase!r}"
            )


def test_the_description_now_names_the_actual_v2_batch_and_cursor_loop():
    seam()
    loop_text = _docstrings_and_comments(LOOP)
    for phrase in ("max_actions", "MODEL_V2_BATCH", "cursor", "MODEL_REQUEST_LIMIT",
                   "does not consult the Scheduler", "update_plan"):
        assert phrase in loop_text, f"the v2 description never names {phrase!r}"
    context_text = _docstrings_and_comments(CONTEXT)
    for phrase in ("v2", "batch", "cursor", "fixed `EXECUTE` marker"):
        assert phrase in context_text, f"the context description never names {phrase!r}"


def test_context_py_changed_only_in_docstrings_and_comments():
    """Pin context.py's executable structure.

    History: G14.2 wrote this to prove its correction was docstrings/comments only. D5 /
    ZR-PROTOCOL-2 is the *authorized* executable revision that changes rules 1/5, so the pin now
    covers the D5 state. The guard's job is unchanged: any further executable change to context.py
    must be a declared protocol revision and must re-pin this constant deliberately.
    """
    seam()
    tree = ast.parse(CONTEXT.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            body = getattr(node, "body", None)
            if (isinstance(body, list) and body and isinstance(body[0], ast.Expr)
                    and isinstance(body[0].value, ast.Constant)
                    and isinstance(body[0].value.value, str)):
                node.body = body[1:]
    digest = hashlib.sha256(ast.dump(
        tree, annotate_fields=True, include_attributes=False).encode("utf-8")).hexdigest()
    assert digest == CONTEXT_EXECUTABLE_AST_SHA256, (
        "context.py changed executable structure or a string literal outside a declared protocol "
        "revision; re-pin CONTEXT_EXECUTABLE_AST_SHA256 only through an authorized revision"
    )


def test_context_py_renders_the_same_bytes_as_the_preimage():
    seam()
    from zonghe_runtime.runtime.context import ContextEpoch, compile_context
    from zonghe_runtime.runtime.frontier import derive_frontier
    from zonghe_runtime.runtime.log import ExecutionLog
    from zonghe_runtime.runtime.scheduler import StepKind

    frontier = derive_frontier(log=ExecutionLog(run_id="g14-pin", start_wall_time=0.0),
                               core_view=None, authority=None, authoritative_epoch=0)
    # D5: the preimage is the ZR-PROTOCOL-1 frame. Passing the bound version explicitly proves an
    # old run still recomputes the identical protected prefix after ZR-PROTOCOL-2 exists.
    frame = compile_context(task=None, frontier=frontier, scheduled_step=StepKind.EXECUTE,
                            motivated_by=("OPEN_OBLIGATION", "C-1::ev-1"), epoch=ContextEpoch(),
                            protocol_version="ZR-PROTOCOL-1")
    assert frame.prefix_hash == CONTEXT_FRAME_PREFIX_HASH
    assert hashlib.sha256(frame.text.encode("utf-8")).hexdigest() == CONTEXT_FRAME_TEXT_SHA256


def test_zr_protocol_2_recomputes_deterministically_and_moves_the_prefix():
    """D5: the v2 frame is deterministic and its prefix is NOT the v1 prefix."""
    seam()
    from zonghe_runtime.runtime.context import ContextEpoch, compile_context
    from zonghe_runtime.runtime.frontier import derive_frontier
    from zonghe_runtime.runtime.log import ExecutionLog
    from zonghe_runtime.runtime.scheduler import StepKind

    def compile_v2():
        frontier = derive_frontier(log=ExecutionLog(run_id="g14-pin", start_wall_time=0.0),
                                   core_view=None, authority=None, authoritative_epoch=0)
        return compile_context(task=None, frontier=frontier, scheduled_step=StepKind.EXECUTE,
                               motivated_by=("OPEN_OBLIGATION", "C-1::ev-1"), epoch=ContextEpoch(),
                               protocol_version="ZR-PROTOCOL-2")

    first, second = compile_v2(), compile_v2()
    assert first.text == second.text and first.prefix_hash == second.prefix_hash, (
        "the v2 frame must recompute byte-identically"
    )
    assert first.prefix_hash != CONTEXT_FRAME_PREFIX_HASH, (
        "negative control: a ZR-PROTOCOL-2 run must never reuse the ZR-PROTOCOL-1 prefix"
    )
    assert first.prefix_hash == "b5d2c3fab5944c1d"
    assert hashlib.sha256(first.text.encode("utf-8")).hexdigest() == (
        "3973a6426de208831585d74c7650cc6bf07faf3108a94ae7917aba39cccaebe4"
    )


def test_protocol_rules_are_version_bound_and_rules_1_and_5_are_the_only_change():
    """D5: v1 text is frozen; v2 corrects rules 1/5 and leaves 2-4 identical."""
    seam()
    from zonghe_runtime.runtime.context import protocol_rules

    v1 = protocol_rules("ZR-PROTOCOL-1")
    v2 = protocol_rules("ZR-PROTOCOL-2")
    assert tuple(k for k, _ in v1) == (
        "scheduler-owns-step", "content-not-control", "finish-is-a-proposal", "no-authority",
        "one-step-per-turn",
    )
    assert tuple(k for k, _ in v2) == (
        "runtime-serves-execute", "content-not-control", "finish-is-a-proposal", "no-authority",
        "batch-with-cursor",
    )
    # Rules 2-4 are unchanged; only 1 and 5 differ.
    assert v1[1:4] == v2[1:4]
    assert v1[0] != v2[0] and v1[4] != v2[4]
    assert "EXECUTE" in v2[0][1] and "cursor" in v2[4][1]


def test_protocol_version_from_log_recovers_the_binding():
    """D5: a durable log's last CONTEXT_COMPILED detail binds the resumed protocol.

    Old pre-D5 logs carry no `protocol=` token and bind to ZR-PROTOCOL-1 (the only protocol that
    could have produced them); a fresh log binds to nothing (the caller keeps its default).
    """
    seam()
    from zonghe_runtime.runtime.context import protocol_version_from_log
    from zonghe_runtime.runtime.log import Actor, ExecutionLog, RuntimeEventKind

    fresh = ExecutionLog(run_id="fresh", start_wall_time=0.0)
    assert protocol_version_from_log(fresh) is None

    def compile_into(log, protocol_version):
        log.append(actor=Actor.RUNTIME, kind=RuntimeEventKind.CONTEXT_COMPILED,
                   authority_epoch=0, wall_time=0.0,
                   detail=f"context turn=0 epoch=1 prefix=abc protocol={protocol_version} "
                          f"chars=0/0 prefix_chars=0 reasons=none zones=Z0=SKIPPED outcome=x")

    bound_v1 = ExecutionLog(run_id="v1", start_wall_time=0.0)
    compile_into(bound_v1, "ZR-PROTOCOL-1")
    assert protocol_version_from_log(bound_v1) == "ZR-PROTOCOL-1"

    bound_v2 = ExecutionLog(run_id="v2", start_wall_time=0.0)
    compile_into(bound_v2, "ZR-PROTOCOL-2")
    assert protocol_version_from_log(bound_v2) == "ZR-PROTOCOL-2"

    pre_d5 = ExecutionLog(run_id="pre", start_wall_time=0.0)
    pre_d5.append(actor=Actor.RUNTIME, kind=RuntimeEventKind.CONTEXT_COMPILED,
                  authority_epoch=0, wall_time=0.0,
                  detail="context turn=0 epoch=1 prefix=abc chars=0/0 prefix_chars=0 "
                         "reasons=none zones=Z0=SKIPPED outcome=x")
    assert protocol_version_from_log(pre_d5) == "ZR-PROTOCOL-1"


def test_the_run_v2_docstring_describes_budgeted_turns_and_the_declaration_tool():
    seam()
    tree = ast.parse(LOOP.read_text(encoding="utf-8"))
    found = [ast.get_docstring(node, clean=False) for node in ast.walk(tree)
             if isinstance(node, ast.FunctionDef) and node.name == "_run_v2"]
    assert found and found[0], "_run_v2 lost its description"
    doc = found[0].lower()
    for phrase in ("max_actions", "cursor", "budgeted", "no scheduler", "update_plan"):
        assert phrase in doc, f"_run_v2's description never names {phrase!r}"
