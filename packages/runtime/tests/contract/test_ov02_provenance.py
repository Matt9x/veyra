"""OV02 typed facts use existing durable records and never replay an effect."""
import hashlib
import json
import sqlite3
from types import SimpleNamespace
from dataclasses import replace

import pytest

from zonghe_runtime.abi import RuntimeEventKind
from zonghe_runtime.runtime import log as log_module
from zonghe_runtime.runtime.durability import DurableExecutionLog
from zonghe_runtime.runtime.log import Actor, AttemptRef, ExecutionLog, LogEntry, LogIntegrityError
from zonghe_runtime.runtime.providers import ProviderFailure, ProviderFailureKind


def _make_session(tmp_path, transport):
    from test_upg1_session_v05_composition import native_files, bounds, CORE, RUNTIME
    from zonghe_runtime.runtime.native_model import NativeModelAdapter
    from zonghe_runtime.runtime.providers import ProviderSpec, RateLimitProfile
    from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
    from zonghe_runtime.runtime.session import RuntimeSession
    workspace, host, profile = native_files(tmp_path)
    value = json.loads(host.read_text(encoding="utf-8"))
    value["tool_effects"]["list_tree"] = "PURE_READ"
    host.write_text(json.dumps(value), encoding="utf-8")
    (workspace / "one.txt").write_text("one", encoding="utf-8")
    model = NativeModelAdapter(ProviderSpec(provider_id="ov02-offline", model="fixture",
        base_url="https://example.invalid/v1", api_key_env="UNUSED",
        rate_limit=RateLimitProfile(max_retries=0)), transport=transport,
        credential_resolver=lambda _: "")
    return RuntimeSession(core_root=CORE, runtime_root=RUNTIME, workspace=workspace,
        meta_root=tmp_path / "meta", run_home=tmp_path / "state", native_host_config=host,
        tool_call_bounds=bounds(), model_request_bounds=ResourceBounds(requests=1, tool_calls=0,
            tokens=50, output_bytes=8192, wall_seconds=30), model=model,
        permission_profile=profile, use_workspace_catalogue=True)


def _fact():
    assert hasattr(log_module, "CoreSettlementFact"), "OV02 typed Core settlement is missing"
    return log_module.CoreSettlementFact(origin="TASK_EXECUTION", invocation_id="invocation-1",
        tool_id="apply_patch", core_action="apply_patch", effect_class="RECONCILABLE_WRITE",
        observation_outcome="SUCCEEDED", observation_known=True, affected_paths=("hello.py",),
        core_settlement_state="SETTLED", core_outcome="applied", core_epoch=7,
        core_invocation_id="invocation-1", core_locators=("opaque-core-locator",),
        usage_outcome_certainty="known", usage_reservation_id="usage-1")


def _ref(**extra):
    return AttemptRef(attempt_id="attempt-1", invocation_id="invocation-1", tool_id="apply_patch",
        effect_class="RECONCILABLE_WRITE", args_digest="args", phase="OBSERVED_KNOWN",
        payload_digest="payload", effect_receipt="adapter-receipt", **extra)


def test_legacy_payload_digest_does_not_acquire_optional_fact_keys():
    ref = _ref()
    legacy = dict(attempt_id="attempt-1", invocation_id="invocation-1", tool_id="apply_patch",
        effect_class="RECONCILABLE_WRITE", args_digest="args", phase="OBSERVED_KNOWN",
        attempt_number=0, payload_digest="payload", effect_receipt="adapter-receipt")
    assert ref.to_payload() == legacy
    entry = LogEntry(seq=0, wall_time=0, actor=Actor.RUNTIME,
        kind=RuntimeEventKind.SETTLEMENT_RECORDED, authority_epoch=7, attempt=ref)
    expected = dict(seq=0, actor="runtime", kind=entry.kind.value, authority_epoch=7,
        detail="", core_event_id=None, core_quote=None, attempt=legacy)
    encoded = json.dumps(expected, sort_keys=True, separators=(",", ":"))
    assert entry.payload_for_digest() == encoded
    assert entry.payload_digest == hashlib.sha256(encoded.encode()).hexdigest()[:32]


def test_new_typed_core_fact_roundtrips_in_existing_attempt_column(tmp_path):
    fact = _fact()
    path = tmp_path / "run.db"
    log = DurableExecutionLog(run_id="isolated", start_wall_time=0, path=path)
    log.append(actor=Actor.RUNTIME, kind=RuntimeEventKind.SETTLEMENT_RECORDED,
        authority_epoch=7, wall_time=1, detail="non-authoritative", attempt=_ref(core_settlement=fact))
    digest = log.entries[-1].chain_digest
    log.close()
    reopened = DurableExecutionLog(run_id="isolated", start_wall_time=0, path=path)
    try:
        assert reopened.entries[-1].entry.attempt.core_settlement == fact
        assert reopened.entries[-1].chain_digest == digest
        reopened.verify_chain()
        columns = {row[1] for row in reopened._conn.execute("PRAGMA table_info(events)")}
        assert "core_settlement" not in columns
        assert json.loads(reopened._conn.execute("SELECT attempt FROM events").fetchone()[0])["core_settlement"] == fact.to_payload()
    finally:
        reopened.close()


def test_core_fact_tampering_breaks_existing_log_chain(tmp_path):
    path = tmp_path / "run.db"
    log = DurableExecutionLog(run_id="isolated", start_wall_time=0, path=path)
    log.append(actor=Actor.RUNTIME, kind=RuntimeEventKind.SETTLEMENT_RECORDED,
        authority_epoch=7, wall_time=1, attempt=_ref(core_settlement=_fact()))
    log.close()
    with sqlite3.connect(path) as connection:
        payload = json.loads(connection.execute("SELECT attempt FROM events").fetchone()[0])
        payload["core_settlement"]["usage_outcome_certainty"] = "unknown"
        connection.execute("UPDATE events SET attempt=?", (json.dumps(payload),))
    with pytest.raises(LogIntegrityError):
        DurableExecutionLog(run_id="isolated", start_wall_time=0, path=path)


@pytest.mark.parametrize("change", [dict(invocation_id="other"), dict(tool_id="read_file"),
    dict(effect_class="PURE_READ"), dict(core_invocation_id="other")])
def test_typed_source_identity_must_match_its_enclosing_attempt(change):
    with pytest.raises(ValueError, match="SETTLEMENT.*BINDING"):
        _ref(core_settlement=replace(_fact(), **change))


def test_typed_core_epoch_must_match_the_enclosing_log_entry():
    with pytest.raises(LogIntegrityError, match="epoch"):
        LogEntry(seq=0, wall_time=1, actor=Actor.RUNTIME,
            kind=RuntimeEventKind.SETTLEMENT_RECORDED, authority_epoch=8,
            attempt=_ref(core_settlement=_fact()))


@pytest.mark.parametrize("commit_ack_lost", [False, True])
def test_durable_quote_is_not_consumable_until_commit_ack_or_readback(tmp_path, commit_ack_lost):
    path = tmp_path / "source.db"
    log = DurableExecutionLog(run_id="source", start_wall_time=0, path=path)
    actual = log._conn
    class LostWrite:
        def execute(self, sql, *args):
            if not commit_ack_lost and sql.startswith("INSERT INTO events"):
                raise OSError("synthetic source insert failure")
            answer = actual.execute(sql, *args)
            if commit_ack_lost and sql == "COMMIT":
                raise OSError("synthetic commit acknowledgement loss")
            return answer
        def __getattr__(self, name):
            return getattr(actual, name)
    log._conn = LostWrite()
    try:
        with pytest.raises(Exception):
            log.append(actor=Actor.RUNTIME, kind=RuntimeEventKind.SETTLEMENT_RECORDED,
                authority_epoch=7, wall_time=1, attempt=_ref(core_settlement=_fact()))
        assert hasattr(log, "committed_entries"), "a staged in-memory fact must not become consumer truth"
        assert log.committed_entries == ()
        log._conn = actual
        with pytest.raises(LogIntegrityError, match="reopen"):
            log.append(actor=Actor.RUNTIME, kind=RuntimeEventKind.MODEL_TURN,
                authority_epoch=7, wall_time=2, detail="must not continue after failed durable write")
    finally:
        log._conn = actual
        log.close()
    reopened = DurableExecutionLog(run_id="source", start_wall_time=0, path=path)
    try:
        assert len(reopened.committed_entries) == (1 if commit_ack_lost else 0)
    finally:
        reopened.close()


@pytest.mark.parametrize("kind,status", [(ProviderFailureKind.TIMEOUT, None),
    (ProviderFailureKind.SERVER_ERROR, 503), (ProviderFailureKind.CONNECTION_FAILED, None)])
def test_model_termination_only_copies_typed_allowlisted_fields(kind, status):
    from zonghe_runtime.runtime import loop as loop_module
    assert hasattr(loop_module, "model_termination_fact"), "OV02 typed termination producer is missing"
    error = ProviderFailure("PRIVATE-BODY token=PRIVATE", kind=kind,
        provider_id="PRIVATE-PROVIDER", request_id="PRIVATE-REQUEST", status_code=status)
    fact = loop_module.model_termination_fact(error)
    payload = fact.to_payload()
    assert payload == dict(reason="MODEL_REQUEST_FAILED_OR_UNKNOWN", state="UNKNOWN",
        failure_kind=kind.value, status_code=status, model_reply_available=False)
    assert "PRIVATE" not in json.dumps(payload)


def test_untyped_exception_or_invalid_status_does_not_invent_a_provider_cause():
    from zonghe_runtime.runtime import loop as loop_module
    assert hasattr(loop_module, "model_termination_fact"), "OV02 typed termination producer is missing"
    fact = loop_module.model_termination_fact(RuntimeError("PRIVATE-BODY"))
    assert fact.failure_kind is None and fact.status_code is None
    error = ProviderFailure("PRIVATE", kind=ProviderFailureKind.SERVER_ERROR,
        provider_id="PRIVATE", status_code=True)
    assert loop_module.model_termination_fact(error).status_code is None


@pytest.mark.parametrize("refused", [False, True])
def test_core_success_unknown_usage_and_refusal_remain_separate_facts(refused):
    from zonghe_runtime.abi import SettleEffectResult, ABIRefusal, ABIRefusalReason
    from zonghe_runtime.runtime.real_core_client_v05 import UsageSettlementResult
    assert hasattr(log_module, "core_settlement_ref")
    attempt = SimpleNamespace(attempt_id="attempt", attempt_number=1,
        proposal=SimpleNamespace(tool_id="apply_patch", args_digest="args"),
        effect_class=SimpleNamespace(value="RECONCILABLE_WRITE"),
        state=SimpleNamespace(value="OBSERVED_KNOWN"))
    observation = SimpleNamespace(verdict=SimpleNamespace(value="SUCCEEDED"),
        affected_paths=("hello.py",), payload_digest="digest", effect_receipt="receipt")
    dispatch = SimpleNamespace(attempt=attempt, observation=observation, known=True)
    answer = (ABIRefusal(reason=ABIRefusalReason.SETTLEMENT_UNAUTHORIZED, detail="PRIVATE-BODY")
        if refused else SettleEffectResult(invocation_id="inv", settlement_state="SETTLED",
            outcome="applied", decided_under_authority_epoch=7))
    usage = UsageSettlementResult(reservation_id="reservation", actual=None,
        outcome_certainty="unknown", released=False, overrun=False)
    reference = log_module.core_settlement_ref(dispatch, invocation_id="inv",
        core_action="apply_patch", answer=answer, usage=usage, origin="TASK_EXECUTION", epoch=7)
    fact = reference.core_settlement
    assert reference.phase == attempt.state.value
    assert fact.observation_known is True and fact.usage_outcome_certainty == "unknown"
    assert fact.core_outcome == (None if refused else "applied")
    assert fact.core_epoch == (None if refused else 7)
    assert fact.refusal_code == ("SETTLEMENT_UNAUTHORIZED" if refused else None)
    assert "PRIVATE" not in json.dumps(fact.to_payload())


def test_real_runtime_failure_persists_typed_reason_without_replay(tmp_path, monkeypatch):
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    calls = []
    class FailureTransport:
        def send(self, request, *, timeout_s):
            calls.append(request)
            raise ProviderFailure("PRIVATE-BODY", kind=ProviderFailureKind.CONNECTION_FAILED,
                provider_id="PRIVATE-PROVIDER", status_code=502)
    session = _make_session(tmp_path, FailureTransport())
    try:
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="ov02-failed")
        with pytest.raises(ProviderFailure):
            session.execute_loop()
        assert hasattr(log_module, "model_termination_facts"), "typed termination reader is missing"
        facts = log_module.model_termination_facts(session.log)
        assert len(facts) == 1
        assert facts[0][1].failure_kind == "CONNECTION_FAILED"
        assert facts[0][1].status_code == 502
        assert facts[0][1].state == "UNKNOWN"
        assert len(calls) == 1
        database, run_id = session.log.path, session.log.run_id
        event = next(json.loads(link.entry.detail) for link in session.log
            if '"MODEL_V2_FAILED"' in link.entry.detail)
        assert event["failureKind"] == "CONNECTION_FAILED" and event["statusCode"] == 502
        assert "PRIVATE" not in json.dumps(event)
    finally:
        session.close()
    reopened = DurableExecutionLog(run_id=run_id, start_wall_time=0, path=database)
    try:
        assert log_module.model_termination_facts(reopened)[0][1].failure_kind == "CONNECTION_FAILED"
        assert len(calls) == 1
    finally:
        reopened.close()


def test_real_task_and_inspector_actions_have_separate_typed_origins(tmp_path, monkeypatch):
    from test_upg2_native_model_v2 import Transport, reply
    from zonghe_runtime.runtime.native_workbench import NativeWorkbenchDispatcher
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    transport = Transport([reply("chat_completions", calls=(("read_file", {"path": "one.txt"}),)),
                           reply("chat_completions", text="read complete")])
    session = _make_session(tmp_path, transport)
    try:
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="ov02-origins")
        session.execute_loop()
        task_facts = [getattr(link.entry.attempt, "core_settlement", None)
            for link in session.log if link.entry.attempt]
        task_facts = [fact for fact in task_facts if fact is not None]
        assert task_facts, "Core answer is still recorded only as prose"
        task = task_facts[-1]
        assert task.origin == "TASK_EXECUTION" and task.tool_id == "read_file"
        assert task.core_settlement_state == "SETTLED" and task.usage_outcome_certainty == "known"
        assert task.core_epoch == session.authority_epoch
        assert task.affected_paths == () and task.effect_class == "PURE_READ"
        state = NativeWorkbenchDispatcher(session).run("ov02-inspect", "catalogue", {})
        assert state["state"] == "APPLIED"
        row = state["rows"][-1]
        assert row["core_settlement"]["origin"] == "INSPECTOR"
        assert row["core_settlement"]["tool_id"] == "list_tree"
        assert row["core_settlement"]["usage_outcome_certainty"] == "known"
        assert row["core_settlement"]["affected_paths"] == []
        assert len(transport.requests) == 2
        disk = json.loads(NativeWorkbenchDispatcher(session)._path("ov02-inspect").read_bytes())
        assert disk["rows"][-1]["core_settlement"] == row["core_settlement"]
    finally:
        session.close()


def test_typed_source_append_failure_cannot_replay_an_already_settled_effect(tmp_path, monkeypatch):
    from test_upg2_native_model_v2 import Transport, reply
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    transport = Transport([reply("chat_completions", calls=(("read_file", {"path": "one.txt"}),))])
    session = _make_session(tmp_path, transport)
    try:
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="ov02-source-save-failed")
        original = session.log.append
        def save_failed(**kwargs):
            reference = kwargs.get("attempt")
            if reference is not None and getattr(reference, "core_settlement", None) is not None:
                raise OSError("synthetic typed source write failure")
            return original(**kwargs)
        monkeypatch.setattr(session.log, "append", save_failed)
        with pytest.raises(OSError, match="synthetic typed source write failure"):
            session.execute_loop()
        assert len(transport.requests) == 1
        assert len(session.broker.adapters["read_file"].invocations) == 1
        monkeypatch.setattr(session.log, "append", original)
        resumed = session.execute_loop()
        assert resumed.termination_reason == "UNKNOWN_PENDING_ACTION_REQUIRES_REVIEW"
        assert len(transport.requests) == 1
        assert len(session.broker.adapters["read_file"].invocations) == 1
    finally:
        session.close()
