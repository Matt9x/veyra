"""G01 Task 3 slices A+B test matrix (PLAN A1-A7, B1-B8): model deployment identity, the
continuation fact and the early gate.

Every fixture here is synthetic: no real profile, credential, private data,
model service or GUI is read. The Core peer is the same real local 0.5 subprocess
the other native contract tests use, on a disposable offline admission.

The DTO seam (``runtime/native_repair.py``) is a slice-A deliverable, so tests
that need it import it lazily through :func:`native_repair_dto`; before the seam
exists they fail with a labeled seam-absent assertion instead of an accidental
collection error. The session-level scenarios observe only pre-existing seams
(durable event details, transport/credential counters) and therefore redden on
behavior alone.
"""
import hashlib
import json
import sys
from dataclasses import replace as dataclass_replace
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_upg1_session_v05_composition import bounds, CORE, RUNTIME
from veritas.authority import HumanConfirmation, TaskDraft
from veritas.contracts import VerificationCheck
from veritas.native_acceptance import digest as core_digest
from veritas.owner_migration import workspace_identity

from zonghe_runtime.desktop.native_config import NativeProviderConfig, NativeProviderService
from zonghe_runtime.runtime.log import Actor, RuntimeEventKind
from zonghe_runtime.runtime.model_turns import (ModelAction, ModelTurnResult, ModelUsage, TurnTermination,
                                                arguments_digest)
from zonghe_runtime.runtime.provider_transport import HttpResponse, StreamResponse
from zonghe_runtime.runtime.providers import ProviderFailure, ProviderSpec, RateLimitProfile
from zonghe_runtime.runtime.real_core_client_v05 import NativeTaskAuthorityResult, ResourceBounds
from zonghe_runtime.runtime.session import RuntimeSession

READ_FILE_ARGS = '{"path":"notes.txt"}'
SIGNATURE_MARKER = "synthetic-signed-thinking-signature-7f3a"
REDACTED_MARKER = "synthetic-redacted-blob-9c21"
ENCRYPTED_MARKER = "synthetic-encrypted-content-5d44"
THINKING_MARKER = "synthetic-private-thinking-body-2b8e"

REPAIR_POLICY = {
    "version": 1,
    "mode": "model_coding_nonphase",
    "diagnostics": {
        "version": 1,
        "purpose": "public_repair_v1",
        "allowed_checks": [{"check_id": "synthetic-check", "check_contract_sha256": "a" * 64,
                            "checker_resources": [{"path": "checks/synthetic.py", "sha256": "b" * 64}]}],
        "max_page_bytes": 512,
        "max_pages_per_evidence": 1,
        "max_bytes_per_evidence": 1024,
        "max_bytes_per_run": 4096,
    },
}


def native_repair_dto():
    try:
        from zonghe_runtime.runtime import native_repair
    except ModuleNotFoundError as exc:  # pragma: no cover - RED phase marker only
        raise AssertionError("SLICE-A SEAM ABSENT: runtime/native_repair.py is not implemented yet") from exc
    return native_repair


CHECKER_BODY = "print('synthetic check ok')\n"
CHECK_FIELDS = dict(check_id="synthetic-check", criterion_ids=["read-note"],
                    argv=["python", "checks/synthetic.py"], cwd=".", timeout_s=60)
CHECK_CONTRACT_DIGEST = core_digest(VerificationCheck(**CHECK_FIELDS).model_dump(mode="json"))
CHECKER_SHA256 = hashlib.sha256(CHECKER_BODY.encode("utf-8")).hexdigest()


def repair_host_files(tmp_path, *, policy=True, capabilities=("read", "write"), finish=False):
    # `finish=True` adds exactly what the real Core finish operations require
    # (an artifact root and a matrix-supported criterion method); the A-matrix
    # fixture keeps its original shape so the no-policy baseline stays
    # event-identical (A7).
    ws = tmp_path / "workspace"
    ws.mkdir(parents=True, exist_ok=True)
    if finish:
        (tmp_path / "state" / "artifacts").mkdir(parents=True, exist_ok=True)
    (ws / "notes.txt").write_text("note", encoding="utf-8")
    (ws / "checks").mkdir()
    (ws / "checks" / "synthetic.py").write_bytes(CHECKER_BODY.encode("utf-8"))
    draft = {"draft_id": "g01-recovery-draft", "schema_version": 5, "user_intent": "inspect note",
             "request": {"value": "inspect note", "origin": "user"},
             "success_conditions": [{"value": {"criterion_id": "read-note", "description": "read note",
                                               "evidence_method": "human_review" if finish else "run_tests",
                                               "evidence_paths": ["notes.txt"]},
                                     "origin": "user"}],
             "allowed_paths": [{"value": ".", "origin": "user"}],
             "must_not_modify": [{"value": "checks/synthetic.py", "origin": "user"}],
             "verification_plan": [{"value": dict(CHECK_FIELDS), "origin": "user"}],
             "repo_root": str(ws)}
    confirmation = {"confirmation_id": "g01-fixture-confirm",
                    "draft_digest": TaskDraft.model_validate(draft).digest(),
                    "confirmed_by": "fixture-operator", "confirmed_by_user": True}
    config = {"task_id": "T-G01-RECOVERY", "workspace_id": workspace_identity(str(ws))["workspace_id"], "draft": draft,
              "confirmation": confirmation,
              "workspace_registry_path": str(tmp_path / "workspace-registry.sqlite3"),
              "entry_qualification": "offline_disposable_v05", "runtime_source_root": None,
              "budget": {"requests": 20, "tool_calls": 20, "tokens": 100000, "output_bytes": 1000000, "wall_seconds": 10000},
              "capabilities": list(capabilities), "holder": "runtime-session-test",
              "lease_expires_at": "2999-01-01T00:00:00Z",
              "tool_effects": {"read_file": "PURE_READ", "run_tests": "NON_IDEMPOTENT_COMMAND"},
              "command_executables": {"python": str(Path(sys.executable).resolve())}}
    if finish:
        config["artifact_root"] = str(tmp_path / "state" / "artifacts")
    if policy:
        policy_value = json.loads(json.dumps(REPAIR_POLICY))
        policy_value["diagnostics"]["allowed_checks"] = [
            {"check_id": "synthetic-check", "check_contract_sha256": CHECK_CONTRACT_DIGEST,
             "checker_resources": [{"path": "checks/synthetic.py", "sha256": CHECKER_SHA256}]}]
        config["native_repair_policy"] = policy_value
    host = tmp_path / "host.json"
    host.write_text(json.dumps(config), encoding="utf-8")
    profile = tmp_path / "profile.json"
    profile.write_text(json.dumps({"policy_version": "v2",
        "rules": [{"capabilities": ["read", "write"], "authorization": "allow"}]}), encoding="utf-8")
    return ws, host, profile


def provider_config(**overrides):
    value = dict(provider_id="g01-synthetic", name="G01 synthetic fixture", model="synthetic-v2",
                 protocol="chat_completions", base_url="https://127.0.0.1:9/v1", credential_mode="none",
                 request_timeout_seconds=5, max_output_tokens=128, continuation_contract="chat_public_history_v1")
    value.update(overrides)
    return NativeProviderConfig.model_validate(value)


class Counters:
    def __init__(self):
        self.credential = 0

    def resolver(self, spec):
        self.credential += 1
        return ""


class Transport:
    def __init__(self, replies):
        self.replies = list(replies)
        self.requests = []

    def send(self, request, *, timeout_s):
        self.requests.append(request)
        return HttpResponse(200, {}, json.dumps(self.replies.pop(0)).encode())


class StreamingTransport(Transport):
    def stream(self, request, *, timeout_s):
        self.requests.append(request)
        return StreamResponse(200, {}, iter(self.replies.pop(0)))


def build_adapter(config, transport, counters):
    """The real factory entry (desktop/native_config.py) builds the adapter, so the
    slice-A declaration handoff is exercised; the transport is then swapped for the
    synthetic one so no HTTP is ever attempted."""
    service = NativeProviderService(config, test_profile=True, max_output_bytes=65536)
    adapter = service.adapter(config.provider_id)
    adapter._transport = transport
    adapter._credential = counters.resolver
    return adapter


def make_session(adapter, ws, host, profile, tmp_path):
    return RuntimeSession(core_root=CORE, runtime_root=RUNTIME, workspace=ws, meta_root=tmp_path / "meta",
        run_home=tmp_path / "state", native_host_config=host, tool_call_bounds=bounds(),
        model_request_bounds=ResourceBounds(requests=1, tool_calls=0, tokens=4096, output_bytes=65536, wall_seconds=30),
        model=adapter, permission_profile=profile, use_workspace_catalogue=True)


def batch_events(session):
    out = []
    for linked in session._log.entries:
        try:
            item = json.loads(linked.entry.detail)
        except (ValueError, TypeError):
            continue
        if isinstance(item, dict) and item.get("event") == "MODEL_V2_BATCH":
            out.append(item)
    return out


def event_sequence(session):
    out = []
    for linked in session._log.entries:
        kind = linked.entry.kind.value if hasattr(linked.entry.kind, "value") else str(linked.entry.kind)
        try:
            item = json.loads(linked.entry.detail)
        except (ValueError, TypeError):
            out.append([kind, None])
            continue
        out.append([kind, item.get("event")] if isinstance(item, dict) else [kind, None])
    return out


def identity_events(session):
    out = []
    for linked in session._log.entries:
        try:
            item = json.loads(linked.entry.detail)
        except (ValueError, TypeError):
            continue
        if isinstance(item, dict) and item.get("event") == "NATIVE_REPAIR_RUN_IDENTITY":
            out.append(item)
    return out


def durable_marker_leak(session, marker):
    for linked in session._log.entries:
        if marker in linked.entry.detail:
            return True
    for path in session.run_home.rglob("*"):
        if path.is_file() and marker in path.read_bytes().decode("utf-8", errors="replace"):
            return True
    return False


def pause_during_first_effect(session):
    adapter = session.broker.adapters["read_file"]
    invoke = adapter.invoke

    def invoked(call):
        result = invoke(call)
        if len(adapter.invocations) == 1:
            session.inbox_service.submit(request_id="pause", kind="control", content="pause",
                                         payload={"verb": "pause"})
        return result

    adapter.invoke = invoked
    return adapter


def append_event(session, payload):
    session._log.append(actor=Actor.RUNTIME, kind=RuntimeEventKind.MODEL_TURN, authority_epoch=session._epoch,
                        wall_time=1.0, detail=json.dumps(payload))


@pytest.fixture(autouse=True)
def _isolated_run_home(monkeypatch):
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)


# --------------------------------------------------------------------------------------
# shared replies
# --------------------------------------------------------------------------------------

def chat_reply(*, text="Reading", calls=(("read_file", {"path": "notes.txt"}),), extra_message=None,
               extra_top=None, finish=None, list_content=False, legacy_function_call=False):
    message = {"role": "assistant"}
    if list_content:
        message["content"] = [{"type": "text", "text": text}]
    else:
        message["content"] = text
    if extra_message:
        message.update(extra_message)
    if legacy_function_call:
        message["function_call"] = {"name": "read_file", "arguments": READ_FILE_ARGS}
    if calls:
        message["tool_calls"] = [{"id": "c%d" % i, "type": "function",
                                  "function": {"name": name, "arguments": json.dumps(args)}}
                                 for i, (name, args) in enumerate(calls)]
    choice = {"message": message, "finish_reason": finish or ("tool_calls" if calls else "stop")}
    document = {"choices": [choice], "usage": {"prompt_tokens": 7, "completion_tokens": 3}}
    if extra_top:
        document.update(extra_top)
    return document


def anthropic_reply(*, blocks=None, calls=(("read_file", {"path": "notes.txt"}),), text="finished"):
    content = list(blocks or [])
    if text:
        content.append({"type": "text", "text": text})
    for i, (name, args) in enumerate(calls or ()):
        content.append({"type": "tool_use", "id": "c%d" % i, "name": name, "input": args})
    return {"id": "m", "type": "message", "content": content,
            "stop_reason": "tool_use" if calls else "end_turn", "usage": {"input_tokens": 7, "output_tokens": 3}}


def responses_reply(*, output=None, calls=(("read_file", {"path": "notes.txt"}),), text="finished"):
    items = list(output or [])
    if text:
        items.append({"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": text}]})
    for i, (name, args) in enumerate(calls or ()):
        items.append({"type": "function_call", "id": "i%d" % i, "call_id": "c%d" % i, "name": name,
                      "arguments": json.dumps(args)})
    return {"id": "r", "status": "completed", "output": items, "usage": {"input_tokens": 7, "output_tokens": 3}}


def chat_stream_events(*, text="Reading", calls=(("read_file", {"path": "notes.txt"}),), final="[DONE]",
                       extra_frame=None, duplicate_done=False):
    events = [{"choices": [{"index": 0, "delta": {"role": "assistant", "content": text}}]}]
    for i, (name, args) in enumerate(calls):
        events.append({"choices": [{"index": 0, "delta": {"tool_calls": [
            {"index": i, "id": "c%d" % i, "function": {"name": name, "arguments": json.dumps(args)}}]}}]})
    events.append({"choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls" if calls else "stop"}],
                   "usage": {"prompt_tokens": 7, "completion_tokens": 3}})
    if extra_frame is not None:
        events.append(extra_frame)
    lines = ["data: " + json.dumps(event) for event in events]
    if final is not None:
        lines.append("data: " + final)
    if duplicate_done:
        lines.append("data: [DONE]")
    packets = [(line + "\n\n").encode() for line in lines]
    return [piece for packet in packets for piece in packet.splitlines(keepends=True)]


# --------------------------------------------------------------------------------------
# A1 — deployment identity: canonical endpoint classes and named stops
# --------------------------------------------------------------------------------------

def test_a1_endpoint_canonicalization_equivalence_classes():
    dto = native_repair_dto()
    same = [
        ("https://API.Example.com/v1", "https://api.example.com/v1/"),
        ("https://api.example.com", "https://api.example.com/v1"),
        ("http://api.example.com:80/x", "http://api.example.com/x"),
        ("https://api.example.com:443/v1", "https://api.example.com/v1"),
    ]
    for left, right in same:
        assert dto.canonical_endpoint(left, "chat_completions") == dto.canonical_endpoint(right, "chat_completions")
        assert dto.endpoint_digest_of(left, "chat_completions") == dto.endpoint_digest_of(right, "chat_completions")
    # protocol route is part of the identity; path differences never merge
    assert dto.canonical_endpoint("https://api.example.com/v1", "chat_completions").endswith("/v1/chat/completions")
    assert (dto.endpoint_digest_of("https://api.example.com/v1", "chat_completions")
            != dto.endpoint_digest_of("https://api.example.com/v2", "chat_completions"))
    # IPv6: one address in compressed / expanded / uppercase-hex text form merges
    v6_same = ["http://[2001:db8::1]:8080/v1", "http://[2001:0db8:0000:0000:0000:0000:0000:0001]:8080/v1",
               "http://[2001:DB8::1]:8080/v1"]
    digests = {dto.endpoint_digest_of(value, "chat_completions") for value in v6_same}
    assert len(digests) == 1
    assert "2001:db8::1" in dto.canonical_endpoint(v6_same[0], "chat_completions")
    assert dto.endpoint_digest_of("http://[2001:db8::2]:8080/v1", "chat_completions") not in digests
    # userinfo/query/fragment are forbidden
    for bad in ("http://user@127.0.0.1:9/v1", "http://127.0.0.1:9/v1?key=k", "http://127.0.0.1:9/v1#frag",
                "http://127.0.0.1:bad/v1"):
        with pytest.raises(ValueError):
            dto.canonical_endpoint(bad, "chat_completions")
    # only the digest is ever stored on the declaration
    declaration = dto.HostModelDeclarationV1.model_validate({
        "version": 1, "source": "HOST_DECLARED", "provider_id": "p", "model": "m",
        "original_protocol": "chat_completions",
        "endpoint_digest": dto.endpoint_digest_of("https://x.com/v1", "chat_completions"),
        "adapter_contract_version": 2, "codec_version": 1, "continuation_contract": "chat_public_history_v1",
        "reasoning_capability": {}, "streaming": False})
    assert set(declaration.model_dump(mode="json").keys()) == {
        "version", "source", "provider_id", "model", "original_protocol", "endpoint_digest",
        "adapter_contract_version", "codec_version", "continuation_contract", "reasoning_capability", "streaming"}
    assert dto.HEX64_PATTERN.match(declaration.endpoint_digest)


def test_a1_deployment_change_stops_named_before_credential(tmp_path):
    from zonghe_runtime.runtime.native_model import NativeModelAdapter
    ws, host, profile = repair_host_files(tmp_path)
    counters = Counters()
    transport = Transport([chat_reply(), chat_reply(calls=(), text="resumed")])
    adapter = build_adapter(provider_config(), transport, counters)
    session = make_session(adapter, ws, host, profile, tmp_path)
    try:
        session.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-a1")
        pause_during_first_effect(session)
        first = session.execute_loop()
        assert first.termination_reason == "USER_PAUSE" and len(transport.requests) == 1
        assert len(identity_events(session)) == 1
        occupied_before = session.core.budget_view()["occupied"]
    finally:
        session.close()
    anthropic_document = {"id": "m", "type": "message",
                          "content": [{"type": "text", "text": "after change"}],
                          "stop_reason": "end_turn", "usage": {"input_tokens": 7, "output_tokens": 3}}
    mutations = [
        (provider_config(model="changed-model"), Transport([chat_reply(calls=(), text="after change")]),
         "MODEL_DEPLOYMENT_CHANGED"),
        (provider_config(base_url="https://127.0.0.1:9/v2"), Transport([chat_reply(calls=(), text="after change")]),
         "MODEL_DEPLOYMENT_CHANGED"),
        (provider_config(protocol="anthropic_messages", continuation_contract="native_private_continuation_v1"),
         Transport([anthropic_document]), "MODEL_PROTOCOL_CHANGED"),
        (provider_config(streaming=True), Transport([chat_reply(calls=(), text="after change")]),
         "MODEL_DEPLOYMENT_CHANGED"),
        (provider_config(reasoning_capability={"chat_summary_field": "reasoning"}),
         Transport([chat_reply(calls=(), text="after change")]), "MODEL_DEPLOYMENT_CHANGED"),
        (provider_config(continuation_contract=None), Transport([chat_reply(calls=(), text="after change")]),
         "MODEL_DEPLOYMENT_UNKNOWN"),
    ]
    for index, (changed, transport2, expected_stop) in enumerate(mutations):
        counters2 = Counters()
        adapter2 = build_adapter(changed, transport2, counters2)
        session2 = make_session(adapter2, ws, host, profile, tmp_path)
        try:
            session2.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-a1")
            session2.inbox_service.submit(request_id="resume", kind="control", content="resume",
                                          payload={"verb": "resume"})
            result = session2.execute_loop()
            assert result.termination_reason == expected_stop, (index, result.termination_reason)
            assert result.outcome.value == "STOPPED_FOR_SAFETY"
            assert transport2.requests == []
            assert counters2.credential == 0
            occupied = session2.core.budget_view()["occupied"]
            assert occupied["requests"] == occupied_before["requests"]
        finally:
            session2.close()
    # A hand-built adapter without the factory declaration is equally unprovable.
    counters3 = Counters()
    transport3 = Transport([chat_reply(calls=(), text="no declaration")])
    bare_resolver = getattr(counters3, "resolver")
    bare = NativeModelAdapter(ProviderSpec(provider_id="g01-synthetic", model="synthetic-v2",
        base_url="https://127.0.0.1:9/v1", api_key_env="UNUSED", rate_limit=RateLimitProfile(max_retries=0)),
        transport=transport3, credential_resolver=bare_resolver)
    session3 = make_session(bare, ws, host, profile, tmp_path)
    try:
        session3.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-a1")
        session3.inbox_service.submit(request_id="resume", kind="control", content="resume",
                                      payload={"verb": "resume"})
        assert session3.execute_loop().termination_reason == "MODEL_DEPLOYMENT_UNKNOWN"
        assert transport3.requests == [] and counters3.credential == 0
    finally:
        session3.close()


def test_a1_same_deployment_restart_continues_positive_control(tmp_path):
    ws, host, profile = repair_host_files(tmp_path)
    counters = Counters()
    transport = Transport([chat_reply(calls=(("read_file", {"path": "notes.txt"}),
                                              ("read_file", {"path": "notes.txt"}))),
                           chat_reply(calls=(), text="resumed")])
    adapter = build_adapter(provider_config(), transport, counters)
    session = make_session(adapter, ws, host, profile, tmp_path)
    try:
        session.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-a1-pos")
        pause_during_first_effect(session)
        assert session.execute_loop().termination_reason == "USER_PAUSE"
    finally:
        session.close()
    counters2 = Counters()
    # A trailing-slash base_url normalizes onto the same endpoint identity.
    transport2 = Transport([chat_reply(calls=(), text="resumed")])
    adapter2 = build_adapter(provider_config(base_url="https://127.0.0.1:9/v1/"), transport2, counters2)
    session2 = make_session(adapter2, ws, host, profile, tmp_path)
    try:
        session2.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-a1-pos")
        session2.inbox_service.submit(request_id="resume", kind="control", content="resume",
                                      payload={"verb": "resume"})
        result = session2.execute_loop()
        assert result.outcome.value == "RESPONSE_ENDED" and result.public_text == "resumed"
        assert len(transport2.requests) == 1
        invocations = session2.broker.adapters["read_file"].invocations
        assert len(invocations) == 1 and invocations[0].args["path"] == "notes.txt"
        assert len(identity_events(session2)) == 1
    finally:
        session2.close()


def test_a1_identity_missing_duplicate_or_foreign_reference(tmp_path):
    ws, host, profile = repair_host_files(tmp_path)

    # (a) model history without the original identity is never backfilled.
    counters = Counters()
    transport = Transport([chat_reply(calls=(), text="no identity")])
    adapter = build_adapter(provider_config(), transport, counters)
    session = make_session(adapter, ws, host, profile, tmp_path)
    try:
        session.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-a1-miss")
        legacy_action = ModelAction("c8", "read_file", {"path": "notes.txt"},
                                    arguments_digest({"path": "notes.txt"}), "legacy-binding", "tool")
        old = ModelTurnResult("legacy-turn", "chat_completions", TurnTermination.ACTIONS, "legacy",
                              (legacy_action,), ModelUsage())
        append_event(session, dict(event="MODEL_V2_BATCH", version=2, document=old.document(),
                                   epoch=session._epoch, authority_binding="0" * 64, prefix_hash="0" * 64,
                                   model_reservation_id=None))
    finally:
        session.close()
    counters2 = Counters()
    transport2 = Transport([chat_reply(calls=(), text="must not run")])
    adapter2 = build_adapter(provider_config(), transport2, counters2)
    session2 = make_session(adapter2, ws, host, profile, tmp_path)
    try:
        session2.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-a1-miss")
        assert session2.execute_loop().termination_reason == "MODEL_DEPLOYMENT_UNKNOWN"
        assert transport2.requests == [] and counters2.credential == 0
    finally:
        session2.close()

    # (b) two committed identity events for one run: conflict, no re-binding.
    counters = Counters()
    transport = Transport([chat_reply(), chat_reply(calls=(), text="resumed")])
    adapter = build_adapter(provider_config(), transport, counters)
    session = make_session(adapter, ws, host, profile, tmp_path)
    try:
        session.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-a1-dup")
        pause_during_first_effect(session)
        assert session.execute_loop().termination_reason == "USER_PAUSE"
        stored = identity_events(session)[0]["identity"]
        append_event(session, dict(event="NATIVE_REPAIR_RUN_IDENTITY", version=2, identity=stored))
    finally:
        session.close()
    counters3 = Counters()
    transport3 = Transport([chat_reply(calls=(), text="conflict")])
    adapter3 = build_adapter(provider_config(), transport3, counters3)
    session3 = make_session(adapter3, ws, host, profile, tmp_path)
    try:
        session3.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-a1-dup")
        session3.inbox_service.submit(request_id="resume", kind="control", content="resume",
                                      payload={"verb": "resume"})
        assert session3.execute_loop().termination_reason == "MODEL_IDENTITY_CONFLICT"
        assert transport3.requests == [] and counters3.credential == 0
    finally:
        session3.close()

    # (c) a pending batch whose recovery points at another identity: conflict.
    dto = native_repair_dto()
    counters = Counters()
    transport = Transport([chat_reply(), chat_reply(calls=(), text="resumed")])
    adapter = build_adapter(provider_config(), transport, counters)
    session = make_session(adapter, ws, host, profile, tmp_path)
    try:
        session.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-a1-foreign")
        pause_during_first_effect(session)
        assert session.execute_loop().termination_reason == "USER_PAUSE"
        facts = session.core.host_repair_scope()
        authority = session.core.task_authority(authority_epoch=session._epoch)
        binding = dto.ModelRunBindingV1(run_id=session.run_id, task_id=facts.task_id,
            workspace_id=facts.workspace_id, holder=facts.holder, owner_epoch=facts.owner_epoch,
            authority_revision=facts.authority_revision, engine_generation=facts.engine_generation,
            authority_projection_digest=dto.sha256_canonical(authority.projection.model_dump(mode="json")))
        identity = dto.build_repair_run_identity(binding=binding, declaration=session.model.host_declaration)
        fact = dto.ModelContinuationFactV1(requirement="NONE", contract="chat_public_history_v1",
            recognition="COMPLETE", reason="CONTRACT_COMPLETE", private_kinds=[], complete_parser=True,
            public_actions_digest=dto.sha256_canonical([]))
        recovery = dto.ModelTurnRecoveryV1(model_identity_digest="f" * 64, original_protocol="chat_completions",
                                           continuation=fact, preceding_control_result_id=None)
        action = ModelAction("c0", "read_file", {"path": "notes.txt"}, arguments_digest({"path": "notes.txt"}),
                             "forged-binding", "tool")
        forged = ModelTurnResult("forged-turn", "chat_completions", TurnTermination.ACTIONS, "", (action,),
                                 ModelUsage(), omissions=())
        forged = dataclass_replace(forged, recovery=recovery)
        append_event(session, dict(event="MODEL_V2_BATCH", version=2, document=forged.document(),
                                   epoch=session._epoch, authority_binding="0" * 64, prefix_hash="0" * 64,
                                   model_reservation_id=None))
        cursor = json.loads(next(e.entry.detail for e in reversed(session._log.entries)
                                 if '"MODEL_V2_CURSOR"' in e.entry.detail))["state"]
        cursor.update(batch_id="forged-turn", cursor=0, status="pending", invocation_id="")
        append_event(session, dict(event="MODEL_V2_CURSOR", version=2, state=cursor))
    finally:
        session.close()
    counters4 = Counters()
    transport4 = Transport([chat_reply(calls=(), text="conflict")])
    adapter4 = build_adapter(provider_config(), transport4, counters4)
    session4 = make_session(adapter4, ws, host, profile, tmp_path)
    try:
        session4.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-a1-foreign")
        session4.inbox_service.submit(request_id="resume", kind="control", content="resume",
                                      payload={"verb": "resume"})
        assert session4.execute_loop().termination_reason == "MODEL_IDENTITY_CONFLICT"
        assert transport4.requests == [] and counters4.credential == 0
    finally:
        session4.close()


# --------------------------------------------------------------------------------------
# A2 — binding change, strict DTO discipline, feedback helper purity
# --------------------------------------------------------------------------------------

def patched_scope(session, **updates):
    facts = session.core.host_repair_scope()
    values = facts.model_dump()
    values.update(updates)
    session.core.host_repair_scope = lambda: type(facts).model_validate(values)


def patched_projection(session):
    original = session.core.task_authority

    def patched(*, authority_epoch):
        result = original(authority_epoch=authority_epoch)
        return NativeTaskAuthorityResult(available=True,
                                         projection=result.projection.model_copy(update={"request": "changed-request"}))

    session.core.task_authority = patched


def test_a2_binding_change_stops_named_before_request(tmp_path):
    ws, host, profile = repair_host_files(tmp_path)
    counters = Counters()
    transport = Transport([chat_reply(), chat_reply(calls=(), text="resumed")])
    adapter = build_adapter(provider_config(), transport, counters)
    session = make_session(adapter, ws, host, profile, tmp_path)
    try:
        session.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-a2")
        pause_during_first_effect(session)
        assert session.execute_loop().termination_reason == "USER_PAUSE"
        occupied_before = session.core.budget_view()["occupied"]
    finally:
        session.close()
    for mutation, description in (
        (lambda s: patched_scope(s, owner_epoch=s.core.host_repair_scope().owner_epoch + 1), "owner_epoch"),
        (lambda s: patched_scope(s, authority_revision=s.core.host_repair_scope().authority_revision + 1), "revision"),
        (lambda s: patched_scope(s, engine_generation=s.core.host_repair_scope().engine_generation + 1), "generation"),
        (lambda s: patched_scope(s, workspace_id="changed-workspace"), "workspace"),
        (lambda s: patched_projection(s), "authority_projection"),
    ):
        counters2 = Counters()
        transport2 = Transport([chat_reply(calls=(), text="must not run")])
        adapter2 = build_adapter(provider_config(), transport2, counters2)
        session2 = make_session(adapter2, ws, host, profile, tmp_path)
        try:
            session2.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-a2")
            session2.inbox_service.submit(request_id="resume", kind="control", content="resume",
                                          payload={"verb": "resume"})
            mutation(session2)
            result = session2.execute_loop()
            assert result.termination_reason == "MODEL_RUN_BINDING_CHANGED", (description, result.termination_reason)
            assert transport2.requests == [] and counters2.credential == 0
            occupied = session2.core.budget_view()["occupied"]
            assert occupied["requests"] == occupied_before["requests"]
        finally:
            session2.close()


def test_a2_identity_dtos_are_strict_frozen_and_canonical():
    dto = native_repair_dto()
    binding_args = dict(run_id="run-1", task_id="task-1", workspace_id="ws-1", holder="holder-1",
                        owner_epoch=3, authority_revision=5, engine_generation=2,
                        authority_projection_digest="a" * 64)
    binding = dto.ModelRunBindingV1.model_validate(binding_args)
    assert binding.version == 1
    with pytest.raises(Exception):
        dto.ModelRunBindingV1.model_validate({**binding_args, "owner_epoch": True})
    with pytest.raises(Exception):
        dto.ModelRunBindingV1.model_validate({**binding_args, "owner_epoch": 3.0})
    with pytest.raises(Exception):
        dto.ModelRunBindingV1.model_validate({**binding_args, "owner_epoch": 0})
    with pytest.raises(Exception):
        dto.ModelRunBindingV1.model_validate({**binding_args, "authority_projection_digest": "A" * 64})
    with pytest.raises(Exception):
        dto.ModelRunBindingV1.model_validate({**binding_args, "authority_projection_digest": "a" * 63})
    with pytest.raises(Exception):
        dto.ModelRunBindingV1.model_validate({**binding_args, "extra": 1})
    with pytest.raises(Exception):
        dto.ModelRunBindingV1.model_validate({**binding_args, "run_id": ""})
    with pytest.raises(Exception):
        binding.run_id = "mutated"
    declaration_args = dict(version=1, source="HOST_DECLARED", provider_id="p", model="m",
                            original_protocol="chat_completions", endpoint_digest="b" * 64,
                            adapter_contract_version=2, codec_version=1,
                            continuation_contract="chat_public_history_v1", reasoning_capability={}, streaming=False)
    declaration = dto.HostModelDeclarationV1.model_validate(declaration_args)
    assert declaration.source == "HOST_DECLARED" and declaration.adapter_contract_version == 2
    with pytest.raises(Exception):
        dto.HostModelDeclarationV1.model_validate({**declaration_args, "source": "MODEL_GUESSED"})
    with pytest.raises(Exception):
        dto.HostModelDeclarationV1.model_validate({**declaration_args, "continuation_contract": "invented_contract"})
    with pytest.raises(Exception):
        dto.HostModelDeclarationV1.model_validate({**declaration_args, "endpoint_digest": "z" * 64})
    identity = dto.build_repair_run_identity(binding=binding, declaration=declaration)
    assert identity.version == 1
    assert identity.deployment_fingerprint == dto.sha256_canonical(declaration.model_dump(mode="json"))
    assert identity.model_identity_digest == dto.sha256_canonical(
        {"binding": binding.model_dump(mode="json"), "deployment_fingerprint": identity.deployment_fingerprint})
    same = dto.build_repair_run_identity(binding=dto.ModelRunBindingV1.model_validate(binding_args),
                                         declaration=dto.HostModelDeclarationV1.model_validate(declaration_args))
    assert same.model_identity_digest == identity.model_identity_digest
    for field, value in (("owner_epoch", 4), ("authority_revision", 6), ("engine_generation", 3),
                         ("run_id", "run-2"), ("task_id", "task-2"), ("workspace_id", "ws-2"),
                         ("holder", "holder-2"), ("authority_projection_digest", "c" * 64)):
        moved = dto.ModelRunBindingV1.model_validate({**binding_args, field: value})
        assert dto.build_repair_run_identity(binding=moved, declaration=declaration).model_identity_digest \
            != identity.model_identity_digest, field
    for field, value in (("provider_id", "p2"), ("model", "m2"), ("endpoint_digest", "d" * 64),
                         ("reasoning_capability", {"chat_summary_field": "reasoning"}), ("streaming", True)):
        moved = dto.HostModelDeclarationV1.model_validate({**declaration_args, field: value})
        assert dto.build_repair_run_identity(binding=binding, declaration=moved).deployment_fingerprint \
            != identity.deployment_fingerprint, field
    for field, value in (("original_protocol", "anthropic_messages"),
                         ("continuation_contract", "native_private_continuation_v1")):
        moved_args = {**declaration_args, "original_protocol": "anthropic_messages",
                      "continuation_contract": "native_private_continuation_v1"}
        moved_args[field] = value
        moved = dto.HostModelDeclarationV1.model_validate(moved_args)
        assert dto.build_repair_run_identity(binding=binding, declaration=moved).deployment_fingerprint \
            != identity.deployment_fingerprint, field
    # canonical bytes: fixed flags, strict parse, no Python-loose equality
    assert dto.canonical_bytes({"b": 1, "a": "汉"}) == '{"a":"汉","b":1}'.encode("utf-8")
    assert dto.canonical_equal({"a": 1}, {"a": 1})
    assert not dto.canonical_equal({"a": 1}, {"a": True})
    assert not dto.canonical_equal({"a": 1}, {"a": 1.0})
    with pytest.raises(Exception):
        dto.strict_canonical_value(b'{"a":1,"a":2}')
    with pytest.raises(Exception):
        dto.strict_canonical_value(b'{"a":NaN}')
    with pytest.raises(ValueError):
        dto.canonical_bytes({"a": float("nan")})


def test_a2_continuation_fact_and_recovery_rules():
    dto = native_repair_dto()
    none_fact = dict(requirement="NONE", contract="chat_public_history_v1", recognition="COMPLETE",
                     reason="CONTRACT_COMPLETE", private_kinds=[], complete_parser=True,
                     public_actions_digest="e" * 64)
    fact = dto.ModelContinuationFactV1.model_validate(none_fact)
    assert fact.private_kinds == []
    # a self-reported COMPLETE flag can never mint NONE
    with pytest.raises(Exception):
        dto.ModelContinuationFactV1.model_validate({**none_fact, "recognition": "UNRECOGNIZED"})
    with pytest.raises(Exception):
        dto.ModelContinuationFactV1.model_validate({**none_fact, "complete_parser": False})
    with pytest.raises(Exception):
        dto.ModelContinuationFactV1.model_validate({**none_fact, "private_kinds": ["ANTHROPIC_SIGNED_THINKING"]})
    private = dict(requirement="PRIVATE_REQUIRED", contract="native_private_continuation_v1",
                   recognition="COMPLETE", reason="PRIVATE_PRESENT",
                   private_kinds=["ANTHROPIC_SIGNED_THINKING"], complete_parser=True,
                   public_actions_digest="e" * 64)
    dto.ModelContinuationFactV1.model_validate(private)
    with pytest.raises(Exception):
        dto.ModelContinuationFactV1.model_validate({**private, "recognition": "INCOMPLETE"})
    with pytest.raises(Exception):
        dto.ModelContinuationFactV1.model_validate({**private, "private_kinds": []})
    with pytest.raises(Exception):
        dto.ModelContinuationFactV1.model_validate({**private, "requirement": "NONE"})
    with pytest.raises(Exception):
        dto.ModelContinuationFactV1.model_validate({**private, "private_kinds": ["INVENTED_KIND"]})
    with pytest.raises(Exception):
        dto.ModelContinuationFactV1.model_validate({**private, "reason": "made-up-reason"})
    with pytest.raises(Exception):
        dto.ModelContinuationFactV1.model_validate({**private,
            "private_kinds": ["ANTHROPIC_SIGNED_THINKING", "ANTHROPIC_SIGNED_THINKING"]})
    with pytest.raises(Exception):
        dto.ModelContinuationFactV1.model_validate({**private,
            "private_kinds": ["ANTHROPIC_SIGNED_THINKING", "ANTHROPIC_REDACTED_THINKING"]})
    unknown = dict(requirement="UNKNOWN", contract=None, recognition="UNRECOGNIZED",
                   reason="UNRECOGNIZED_SHAPE", private_kinds=[], complete_parser=False,
                   public_actions_digest="e" * 64)
    dto.ModelContinuationFactV1.model_validate(unknown)
    recovery = dto.ModelTurnRecoveryV1.model_validate(dict(model_identity_digest="f" * 64,
        original_protocol="chat_completions", continuation=none_fact, preceding_control_result_id=None))
    assert recovery.version == 1 and recovery.continuation.requirement == "NONE"
    with pytest.raises(Exception):
        dto.ModelTurnRecoveryV1.model_validate(dict(model_identity_digest="short",
            original_protocol="chat_completions", continuation=none_fact, preceding_control_result_id=None))
    with pytest.raises(Exception):
        dto.ModelTurnRecoveryV1.model_validate(dict(model_identity_digest="f" * 64,
            original_protocol="chat_completions", continuation=none_fact,
            preceding_control_result_id="not-a-digest"))
    # FeedbackModelBindingV1 stays a pure validated association: no state machine here.
    feedback_args = dict(version=1, feedback_id="fb-1", run_id="run-1",
                         model_identity_digest="f" * 64, original_protocol="chat_completions")
    binding = dto.FeedbackModelBindingV1.model_validate(feedback_args)
    assert dto.validate_feedback_binding(feedback_args).model_identity_digest == "f" * 64
    assert dto.feedback_binding_digest(binding) == dto.sha256_canonical(binding.model_dump(mode="json"))
    for field, value in (("feedback_id", "fb-2"), ("run_id", "run-2"), ("model_identity_digest", "0" * 64),
                         ("original_protocol", "anthropic_messages")):
        moved = dto.FeedbackModelBindingV1.model_validate({**feedback_args, field: value})
        assert dto.feedback_binding_digest(moved) != dto.feedback_binding_digest(binding), field
    with pytest.raises(Exception):
        dto.FeedbackModelBindingV1.model_validate({**feedback_args, "state": "CONSUMED"})


# --------------------------------------------------------------------------------------
# A3 — chat complete recognition produces NONE; restart adds exactly one request
# --------------------------------------------------------------------------------------

def assert_identity_and_facts(session, *, protocol, requirement, recognition, complete_parser, kinds):
    stored = identity_events(session)
    assert len(stored) == 1
    batches = batch_events(session)
    assert batches
    recovery = batches[0]["document"]["recovery"]
    assert recovery["original_protocol"] == protocol
    assert recovery["continuation"]["requirement"] == requirement
    assert recovery["continuation"]["recognition"] == recognition
    assert recovery["continuation"]["complete_parser"] is complete_parser
    assert recovery["continuation"]["private_kinds"] == list(kinds)
    return recovery


def test_a3_chat_plain_complete_recognition_is_collector_none(tmp_path):
    ws, host, profile = repair_host_files(tmp_path)
    counters = Counters()
    transport = Transport([chat_reply(), chat_reply(calls=(), text="both read")])
    adapter = build_adapter(provider_config(), transport, counters)
    session = make_session(adapter, ws, host, profile, tmp_path)
    try:
        session.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-a3-plain")
        result = session.execute_loop()
        assert result.outcome.value == "RESPONSE_ENDED" and result.public_text == "both read"
        assert len(transport.requests) == 2
        assert len(session.broker.adapters["read_file"].invocations) == 1
        recovery = assert_identity_and_facts(session, protocol="chat_completions", requirement="NONE",
                                             recognition="COMPLETE", complete_parser=True, kinds=[])
        dto = native_repair_dto()
        # the actions digest covers the complete public action DTO of the original turn
        actions = batch_events(session)[0]["document"]["actions"]
        canonical = [{"call_id": a["call_id"], "tool_id": a["tool_id"], "arguments": a["arguments"],
                      "arguments_digest": a["arguments_digest"], "schema_binding": a["schema_binding"],
                      "category": a["category"]} for a in actions]
        assert canonical
        assert recovery["continuation"]["public_actions_digest"] == dto.sha256_canonical(canonical)
    finally:
        session.close()


def test_a3_chat_stream_complete_recognition_is_collector_none(tmp_path):
    ws, host, profile = repair_host_files(tmp_path)
    counters = Counters()
    transport = StreamingTransport([chat_stream_events(), chat_stream_events(text="streamed reply", calls=())])
    adapter = build_adapter(provider_config(streaming=True), transport, counters)
    session = make_session(adapter, ws, host, profile, tmp_path)
    try:
        session.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-a3-sse")
        result = session.execute_loop()
        assert result.outcome.value == "RESPONSE_ENDED" and result.public_text == "streamed reply"
        assert len(transport.requests) == 2
        assert_identity_and_facts(session, protocol="chat_completions", requirement="NONE",
                                  recognition="COMPLETE", complete_parser=True, kinds=[])
    finally:
        session.close()


def test_a3_restart_new_adapter_adds_exactly_one_request(tmp_path):
    ws, host, profile = repair_host_files(tmp_path)
    counters = Counters()
    transport = Transport([chat_reply(calls=(("read_file", {"path": "notes.txt"}),
                                             ("read_file", {"path": "notes.txt"})))])
    adapter = build_adapter(provider_config(), transport, counters)
    session = make_session(adapter, ws, host, profile, tmp_path)
    try:
        session.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-a3-restart")
        pause_during_first_effect(session)
        assert session.execute_loop().termination_reason == "USER_PAUSE"
        assert len(session.broker.adapters["read_file"].invocations) == 1
        assert len(identity_events(session)) == 1
        recovery_before = batch_events(session)[0]["document"]["recovery"]
    finally:
        session.close()
    counters2 = Counters()
    transport2 = Transport([chat_reply(calls=(), text="after restart")])
    adapter2 = build_adapter(provider_config(), transport2, counters2)
    session2 = make_session(adapter2, ws, host, profile, tmp_path)
    try:
        session2.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-a3-restart")
        session2.inbox_service.submit(request_id="resume", kind="control", content="resume",
                                      payload={"verb": "resume"})
        result = session2.execute_loop()
        assert result.public_text == "after restart"
        assert len(transport2.requests) == 1
        assert len(session2.broker.adapters["read_file"].invocations) == 1
        assert session2.broker.adapters["read_file"].invocations[0].args["path"] == "notes.txt"
        assert len(identity_events(session2)) == 1
        assert batch_events(session2)[0]["document"]["recovery"] == recovery_before
    finally:
        session2.close()


# --------------------------------------------------------------------------------------
# A4 — unrecognized shapes never mint NONE; missing contract stops pre-credential
# --------------------------------------------------------------------------------------

def test_a4_unrecognized_chat_shapes_persist_unknown_and_stop_without_effects(tmp_path):
    ws, host, profile = repair_host_files(tmp_path)
    cases = [
        chat_reply(extra_top={"safety_annotations": {"synthetic": True}}),
        chat_reply(extra_message={"annotations": [{"synthetic": True}]}),
        chat_reply(list_content=True),
    ]
    for index, document in enumerate(cases):
        counters = Counters()
        transport = Transport([document, chat_reply(calls=(), text="must not be requested")])
        adapter = build_adapter(provider_config(), transport, counters)
        session = make_session(adapter, ws, host, profile, tmp_path)
        try:
            session.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-a4-%d" % index)
            result = session.execute_loop()
            assert result.termination_reason == "MODEL_CONTINUATION_UNKNOWN", (index, result.termination_reason)
            assert not session.broker.adapters["read_file"].invocations
            assert len(transport.requests) == 1
            recovery = batch_events(session)[-1]["document"]["recovery"]
            assert recovery["continuation"]["requirement"] == "UNKNOWN", index
            assert recovery["continuation"]["recognition"] == "UNRECOGNIZED", index
            assert recovery["continuation"]["complete_parser"] is False
        finally:
            session.close()


def test_a4_legacy_terminal_persists_incomplete_not_none(tmp_path):
    ws, host, profile = repair_host_files(tmp_path)
    counters = Counters()
    transport = Transport([chat_reply(calls=(("read_file", {"path": "notes.txt"}),), legacy_function_call=True,
                                      finish="function_call"),
                           chat_reply(calls=(), text="must not be requested")])
    adapter = build_adapter(provider_config(), transport, counters)
    session = make_session(adapter, ws, host, profile, tmp_path)
    try:
        session.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-a4-legacy")
        result = session.execute_loop()
        assert result.termination_reason == "MODEL_CONTINUATION_UNKNOWN", result.termination_reason
        recovery = batch_events(session)[-1]["document"]["recovery"]
        assert recovery["continuation"]["requirement"] == "UNKNOWN"
        assert recovery["continuation"]["recognition"] in ("INCOMPLETE", "UNRECOGNIZED")
        assert not session.broker.adapters["read_file"].invocations
        assert len(transport.requests) == 1
    finally:
        session.close()


def test_a4_sse_double_done_and_unsupported_frame_field_never_none(tmp_path):
    ws, host, profile = repair_host_files(tmp_path)
    cases = [
        ("duplicate terminal", chat_stream_events(calls=(), duplicate_done=True)),
        ("unsupported frame field", chat_stream_events(
            calls=(), extra_frame={"choices": [{"index": 0, "delta": {"content": "late"},
                                                "synthetic_extension": True}]})),
    ]
    for index, (description, payload) in enumerate(cases):
        counters = Counters()
        transport = StreamingTransport([payload])
        adapter = build_adapter(provider_config(streaming=True), transport, counters)
        session = make_session(adapter, ws, host, profile, tmp_path)
        try:
            session.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-a4-sse-%d" % index)
            result = session.execute_loop()
            assert result.outcome.value == "RESPONSE_ENDED", (description, result.termination_reason)
            recovery = batch_events(session)[-1]["document"]["recovery"]
            assert recovery["continuation"]["requirement"] == "UNKNOWN", description
            assert recovery["continuation"]["recognition"] == "UNRECOGNIZED", description
        finally:
            session.close()
    # A delta tool_call whose type is not "function" degrades like on the plain path:
    # the old parser completes the turn, the collector refuses NONE, the run stops.
    counters = Counters()
    frames = [
        {"choices": [{"index": 0, "delta": {"role": "assistant", "content": "Reading"}}]},
        {"choices": [{"index": 0, "delta": {"tool_calls": [
            {"index": 0, "type": "tool", "id": "cz", "function": {"name": "read_file", "arguments": READ_FILE_ARGS}}]}}]},
        {"choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}],
         "usage": {"prompt_tokens": 7, "completion_tokens": 3}},
    ]
    packets = [("data: " + json.dumps(frame) + "\n\n").encode() for frame in frames]
    packets.append(b"data: [DONE]\n\n")
    payload = [piece for packet in packets for piece in packet.splitlines(keepends=True)]
    transport = StreamingTransport([payload])
    adapter = build_adapter(provider_config(streaming=True), transport, counters)
    session = make_session(adapter, ws, host, profile, tmp_path)
    try:
        session.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-a4-sse-type")
        result = session.execute_loop()
        assert result.termination_reason == "MODEL_CONTINUATION_UNKNOWN", result.termination_reason
        recovery = batch_events(session)[-1]["document"]["recovery"]
        assert recovery["continuation"]["requirement"] == "UNKNOWN"
        assert recovery["continuation"]["recognition"] == "UNRECOGNIZED"
        assert not session.broker.adapters["read_file"].invocations
    finally:
        session.close()


def test_a4_missing_contract_stops_before_first_credential(tmp_path):
    ws, host, profile = repair_host_files(tmp_path)
    counters = Counters()
    transport = Transport([chat_reply(calls=(), text="must not be requested")])
    adapter = build_adapter(provider_config(continuation_contract=None), transport, counters)
    session = make_session(adapter, ws, host, profile, tmp_path)
    try:
        session.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-a4-nocontract")
        result = session.execute_loop()
        assert result.termination_reason == "MODEL_DEPLOYMENT_UNKNOWN"
        assert transport.requests == [] and counters.credential == 0
        assert not session.broker.adapters["read_file"].invocations
        assert identity_events(session) == []
    finally:
        session.close()


def test_a4_old_pending_document_without_recovery_stops_at_boundary(tmp_path):
    ws, host, profile = repair_host_files(tmp_path)
    counters = Counters()
    transport = Transport([chat_reply(), chat_reply(calls=(), text="resumed")])
    adapter = build_adapter(provider_config(), transport, counters)
    session = make_session(adapter, ws, host, profile, tmp_path)
    try:
        session.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-a4-old")
        pause_during_first_effect(session)
        assert session.execute_loop().termination_reason == "USER_PAUSE"
        # A legacy batch without recovery metadata, with the cursor moved onto it.
        action = ModelAction("c9", "read_file", {"path": "notes.txt"}, arguments_digest({"path": "notes.txt"}),
                             "legacy-binding", "tool")
        old = ModelTurnResult("legacy-actions", "chat_completions", TurnTermination.ACTIONS, "", (action,),
                              ModelUsage())
        append_event(session, dict(event="MODEL_V2_BATCH", version=2, document=old.document(),
                                   epoch=session._epoch, authority_binding="0" * 64, prefix_hash="0" * 64,
                                   model_reservation_id=None))
        cursor = json.loads(next(e.entry.detail for e in reversed(session._log.entries)
                                 if '"MODEL_V2_CURSOR"' in e.entry.detail))["state"]
        cursor.update(batch_id="legacy-actions", cursor=0, status="pending", invocation_id="")
        append_event(session, dict(event="MODEL_V2_CURSOR", version=2, state=cursor))
    finally:
        session.close()
    counters2 = Counters()
    transport2 = Transport([chat_reply(calls=(), text="must not be requested")])
    adapter2 = build_adapter(provider_config(), transport2, counters2)
    session2 = make_session(adapter2, ws, host, profile, tmp_path)
    try:
        session2.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-a4-old")
        session2.inbox_service.submit(request_id="resume", kind="control", content="resume",
                                      payload={"verb": "resume"})
        assert session2.execute_loop().termination_reason == "MODEL_CONTINUATION_UNKNOWN"
        assert transport2.requests == [] and counters2.credential == 0
        assert not session2.broker.adapters["read_file"].invocations
    finally:
        session2.close()
    # A committed document whose recovery payload no longer restores is a named
    # replay stop, never a bare pydantic error.
    counters3 = Counters()
    transport3 = Transport([])
    adapter3 = build_adapter(provider_config(), transport3, counters3)
    session3 = make_session(adapter3, ws, host, profile, tmp_path)
    try:
        session3.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-a4-old")
        corrupt = ModelTurnResult("corrupt-turn", "chat_completions", TurnTermination.ACTIONS, "", (action,),
                                  ModelUsage())
        document = corrupt.document()
        document["recovery"] = {"requirement": "GARBAGE"}
        append_event(session3, dict(event="MODEL_V2_BATCH", version=2, document=document,
                                    epoch=session3._epoch, authority_binding="0" * 64, prefix_hash="0" * 64,
                                    model_reservation_id=None))
    finally:
        session3.close()
    counters4 = Counters()
    transport4 = Transport([chat_reply(calls=(), text="must not be requested")])
    adapter4 = build_adapter(provider_config(), transport4, counters4)
    session4 = make_session(adapter4, ws, host, profile, tmp_path)
    try:
        session4.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-a4-old")
        session4.inbox_service.submit(request_id="resume", kind="control", content="resume",
                                      payload={"verb": "resume"})
        assert session4.execute_loop().termination_reason == "MODEL_RECOVERY_DOCUMENT_INVALID"
        assert transport4.requests == [] and counters4.credential == 0
    finally:
        session4.close()


def test_a4_plain_response_ended_keeps_original_termination(tmp_path):
    ws, host, profile = repair_host_files(tmp_path)
    counters = Counters()
    transport = Transport([chat_reply(calls=(), text="plain done")])
    adapter = build_adapter(provider_config(), transport, counters)
    session = make_session(adapter, ws, host, profile, tmp_path)
    try:
        session.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-a4-ended")
        result = session.execute_loop()
        assert result.outcome.value == "RESPONSE_ENDED" and result.public_text == "plain done"
        assert len(transport.requests) == 1
        assert_identity_and_facts(session, protocol="chat_completions", requirement="NONE",
                                  recognition="COMPLETE", complete_parser=True, kinds=[])
        assert not session.broker.adapters["read_file"].invocations
    finally:
        session.close()


# --------------------------------------------------------------------------------------
# A5 — private continuations are recognized and never persist private material
# --------------------------------------------------------------------------------------

ANTHROPIC_SIGNED = [{"type": "thinking", "thinking": THINKING_MARKER, "signature": SIGNATURE_MARKER}]
ANTHROPIC_REDACTED = [{"type": "redacted_thinking", "data": REDACTED_MARKER}]
RESPONSES_ENCRYPTED = [{"type": "reasoning", "summary": [{"type": "summary_text", "text": "visible summary"}],
                        "encrypted_content": ENCRYPTED_MARKER}]

PRIVATE_CASES = [
    ("anthropic_messages", ANTHROPIC_SIGNED, ["ANTHROPIC_SIGNED_THINKING"], [SIGNATURE_MARKER]),
    ("anthropic_messages", ANTHROPIC_REDACTED, ["ANTHROPIC_REDACTED_THINKING"], [REDACTED_MARKER]),
    ("openai_responses", RESPONSES_ENCRYPTED, ["RESPONSES_ENCRYPTED_ITEM"], [ENCRYPTED_MARKER]),
]


def test_a5_private_required_facts_and_wire_continuation(tmp_path):
    for case_index, (protocol, blocks, kinds, forbidden) in enumerate(PRIVATE_CASES):
        case_base = tmp_path / ("case-%d" % case_index)
        case_base.mkdir()
        ws, host, profile = repair_host_files(case_base)
        counters = Counters()
        document = (anthropic_reply(blocks=blocks, calls=(("read_file", {"path": "notes.txt"}),), text="Reading")
                    if protocol == "anthropic_messages" else
                    responses_reply(output=blocks, calls=(("read_file", {"path": "notes.txt"}),), text="Reading"))
        final = (anthropic_reply(calls=(), text="finished") if protocol == "anthropic_messages"
                 else responses_reply(calls=(), text="finished"))
        transport = Transport([document, final])
        adapter = build_adapter(provider_config(protocol=protocol,
                                                continuation_contract="native_private_continuation_v1"),
                                transport, counters)
        session = make_session(adapter, ws, host, profile, case_base)
        activity = []
        adapter.on_activity = activity.append
        try:
            session.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-a5")
            result = session.execute_loop()
            assert result.outcome.value == "RESPONSE_ENDED", (protocol, result.termination_reason)
            assert len(transport.requests) == 2
            assert len(session.broker.adapters["read_file"].invocations) == 1
            assert_identity_and_facts(session, protocol=protocol, requirement="PRIVATE_REQUIRED",
                                      recognition="COMPLETE", complete_parser=True, kinds=kinds)
            # the private bytes ride the in-memory wire continuation of the next request...
            assert forbidden[0].encode() in transport.requests[1].body
            # ...and never reach any durable surface or activity field
            for marker in forbidden:
                assert not durable_marker_leak(session, marker), (protocol, marker)
            assert not any(marker in json.dumps(activity) for marker in forbidden), protocol
        finally:
            session.close()


def test_a5_stream_signed_thinking_private_required(tmp_path):
    ws, host, profile = repair_host_files(tmp_path)
    counters = Counters()
    events = [
        {"type": "message_start", "message": {"usage": {"input_tokens": 7}}},
        {"type": "content_block_start", "index": 0, "content_block": {"type": "thinking", "thinking": ""}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": THINKING_MARKER}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "signature_delta", "signature": SIGNATURE_MARKER}},
        {"type": "content_block_stop", "index": 0},
        {"type": "content_block_start", "index": 1, "content_block": {"type": "text", "text": ""}},
        {"type": "content_block_delta", "index": 1, "delta": {"type": "text_delta", "text": "Reading"}},
        {"type": "content_block_stop", "index": 1},
        {"type": "content_block_start", "index": 2,
         "content_block": {"type": "tool_use", "id": "c0", "name": "read_file", "input": {}}},
        {"type": "content_block_delta", "index": 2, "delta": {"type": "input_json_delta", "partial_json": READ_FILE_ARGS}},
        {"type": "content_block_stop", "index": 2},
        {"type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": {"output_tokens": 3}},
        {"type": "message_stop"},
    ]
    packets = [("data: " + json.dumps(event) + "\n\n").encode() for event in events]
    payload = [piece for packet in packets for piece in packet.splitlines(keepends=True)]
    final_events = [
        {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "finished"}},
        {"type": "content_block_stop", "index": 0},
        {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 3}},
        {"type": "message_stop"},
    ]
    final_packets = [("data: " + json.dumps(event) + "\n\n").encode() for event in final_events]
    final = [piece for packet in final_packets for piece in packet.splitlines(keepends=True)]
    transport = StreamingTransport([payload, final])
    adapter = build_adapter(provider_config(protocol="anthropic_messages",
                                            continuation_contract="native_private_continuation_v1", streaming=True),
                            transport, counters)
    session = make_session(adapter, ws, host, profile, tmp_path)
    try:
        session.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-a5-sse")
        result = session.execute_loop()
        assert result.outcome.value == "RESPONSE_ENDED", result.termination_reason
        assert len(transport.requests) == 2
        assert_identity_and_facts(session, protocol="anthropic_messages", requirement="PRIVATE_REQUIRED",
                                  recognition="COMPLETE", complete_parser=True, kinds=["ANTHROPIC_SIGNED_THINKING"])
        assert SIGNATURE_MARKER.encode() in transport.requests[1].body
        assert not durable_marker_leak(session, SIGNATURE_MARKER)
    finally:
        session.close()


# --------------------------------------------------------------------------------------
# A6 — missing/unknown continuations stop without the public fallback
# --------------------------------------------------------------------------------------

def paused_private_run(tmp_path, *, blocks):
    ws, host, profile = repair_host_files(tmp_path)
    counters = Counters()
    document = anthropic_reply(blocks=blocks,
                               calls=(("read_file", {"path": "notes.txt"}),
                                      ("read_file", {"path": "notes.txt"})), text="Reading")
    transport = Transport([document, anthropic_reply(calls=(), text="finished")])
    adapter = build_adapter(provider_config(protocol="anthropic_messages",
                                            continuation_contract="native_private_continuation_v1"),
                            transport, counters)
    session = make_session(adapter, ws, host, profile, tmp_path)
    session.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-a6")
    pause_during_first_effect(session)
    first = session.execute_loop()
    assert first.termination_reason == "USER_PAUSE"
    return session, counters, ws, host, profile


def test_a6_cleared_or_mismatched_capture_stops_without_fallback(tmp_path):
    for description_index, (description, rebuild) in enumerate((
        ("cleared memory", lambda stored: {}),
        ("wrong turn key", lambda stored: {(digest, "other-turn"): list(stored.values())[0]}),
        ("wrong identity key", lambda stored: {("f" * 64, turn_id): list(stored.values())[0]}),
    )):
        case_base = tmp_path / ("case-%d" % description_index)
        case_base.mkdir()
        session, counters, ws, host, profile = paused_private_run(case_base, blocks=ANTHROPIC_SIGNED)
        transport = session.model._transport.transport
        try:
            recovery = batch_events(session)[-1]["document"]["recovery"]
            digest, turn_id = recovery["model_identity_digest"], batch_events(session)[-1]["document"]["turn_id"]
            stored = dict(session.model._continuations)
            assert stored
            session.model._continuations.clear()
            session.model._continuations.update(rebuild(stored) if rebuild(stored) else {})
            session.inbox_service.submit(request_id="resume", kind="control", content="resume",
                                         payload={"verb": "resume"})
            credential_before = counters.credential
            requests_before = len(transport.requests)
            effects_before = len(session.broker.adapters["read_file"].invocations)
            result = session.execute_loop()
            assert result.termination_reason == "PRIVATE_CONTINUATION_UNAVAILABLE", description
            assert len(transport.requests) == requests_before
            assert counters.credential == credential_before
            assert len(session.broker.adapters["read_file"].invocations) == effects_before
        finally:
            session.close()


def test_a6_restart_without_capture_stops_named(tmp_path):
    session, counters, ws, host, profile = paused_private_run(tmp_path, blocks=ANTHROPIC_SIGNED)
    session.close()
    counters2 = Counters()
    transport2 = Transport([anthropic_reply(calls=(), text="must not be requested")])
    adapter2 = build_adapter(provider_config(protocol="anthropic_messages",
                                             continuation_contract="native_private_continuation_v1"),
                             transport2, counters2)
    session2 = make_session(adapter2, ws, host, profile, tmp_path)
    try:
        session2.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-a6")
        session2.inbox_service.submit(request_id="resume", kind="control", content="resume",
                                      payload={"verb": "resume"})
        result = session2.execute_loop()
        assert result.termination_reason == "PRIVATE_CONTINUATION_UNAVAILABLE"
        assert transport2.requests == [] and counters2.credential == 0
        assert not session2.broker.adapters["read_file"].invocations
    finally:
        session2.close()


def test_a6_no_private_and_no_public_contract_is_unknown_stop(tmp_path):
    ws, host, profile = repair_host_files(tmp_path)
    counters = Counters()
    transport = Transport([anthropic_reply(blocks=[], calls=(("read_file", {"path": "notes.txt"}),), text="Reading"),
                           anthropic_reply(calls=(), text="must not be requested")])
    adapter = build_adapter(provider_config(protocol="anthropic_messages",
                                            continuation_contract="native_private_continuation_v1"),
                            transport, counters)
    session = make_session(adapter, ws, host, profile, tmp_path)
    try:
        session.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-a6-nopriv")
        result = session.execute_loop()
        assert result.termination_reason == "MODEL_CONTINUATION_UNKNOWN", result.termination_reason
        assert len(transport.requests) == 1
        assert not session.broker.adapters["read_file"].invocations
        recovery = batch_events(session)[-1]["document"]["recovery"]
        assert recovery["continuation"]["requirement"] == "UNKNOWN"
        assert recovery["continuation"]["reason"] == "UNSUPPORTED_PUBLIC_CONTRACT"
        # the adapter itself refuses the public fallback for the UNKNOWN entry:
        # resolve the call/result group so the refusal comes from _messages, not
        # the unresolved-batch wire check
        from zonghe_runtime.runtime.model_turns import ModelAction as _ModelAction
        pending_action = _ModelAction(**batch_events(session)[-1]["document"]["actions"][0])
        session.model.record_tool_result(pending_action, "synthetic result")
        requests_before = len(transport.requests)
        credential_before = counters.credential
        with pytest.raises(ProviderFailure, match="MODEL_CONTINUATION_UNKNOWN"):
            session.model.next_turn(SimpleNamespace(context=SimpleNamespace(text="next")))
        assert len(transport.requests) == requests_before
        assert counters.credential == credential_before
    finally:
        session.close()


def test_a6_unrecognized_extension_block_is_unknown(tmp_path):
    ws, host, profile = repair_host_files(tmp_path)
    counters = Counters()
    transport = Transport([anthropic_reply(blocks=[{"type": "server_tool_use", "id": "srv",
                                                    "name": "web_search", "input": {}}],
                                           calls=(("read_file", {"path": "notes.txt"}),), text="Reading"),
                           anthropic_reply(calls=(), text="must not be requested")])
    adapter = build_adapter(provider_config(protocol="anthropic_messages",
                                            continuation_contract="native_private_continuation_v1"),
                            transport, counters)
    session = make_session(adapter, ws, host, profile, tmp_path)
    try:
        session.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-a6-ext")
        result = session.execute_loop()
        assert result.termination_reason == "MODEL_CONTINUATION_UNKNOWN", result.termination_reason
        assert not session.broker.adapters["read_file"].invocations
        recovery = batch_events(session)[-1]["document"]["recovery"]
        assert recovery["continuation"]["requirement"] == "UNKNOWN"
        assert recovery["continuation"]["recognition"] == "UNRECOGNIZED"
    finally:
        session.close()


# --------------------------------------------------------------------------------------
# A7 — the policy-absent old path is event-identical to the pre-slice baseline
# --------------------------------------------------------------------------------------

BASELINE_SEQUENCE = [
    ["RUNTIME_STARTED", None],
    ["RECOVERY_STARTED", None],
    ["RECOVERY_FINISHED", None],
    ["PROOF_STATE_READ", None],
    ["CONTEXT_COMPILED", None],
    ["MODEL_TURN", "MODEL_V2_BATCH"],
    ["MODEL_TURN", "MODEL_V2_CURSOR"],
    ["MODEL_TURN", "ARTIFACT_SOURCE_REFUSED"],
    ["OBSERVATION_RECORDED", "PUBLIC_RESPONSE"],
    ["MODEL_TURN", "MODEL_V2_CURSOR"],
    ["ACTION_PROPOSED", None],
    ["ACTION_PROPOSED", None],
    ["SETTLEMENT_RECORDED", None],
    ["OBSERVATION_RECORDED", "MODEL_V2_TOOL_RESULT"],
    ["MODEL_TURN", "MODEL_V2_CURSOR"],
    ["PROOF_STATE_READ", None],
    ["CONTEXT_COMPILED", None],
    ["MODEL_TURN", "MODEL_V2_BATCH"],
    ["MODEL_TURN", "MODEL_V2_CURSOR"],
    ["MODEL_TURN", "ARTIFACT_SOURCE_REFUSED"],
    ["OBSERVATION_RECORDED", "PUBLIC_RESPONSE"],
    ["MODEL_TURN", "MODEL_V2_CURSOR"],
    ["MODEL_TURN", "EXTENSION_STOP_RESULT"],
    ["RUNTIME_STOPPED", None],
]


def test_a7_policy_absent_path_matches_baseline_and_enabled_path_differs(tmp_path):
    # Baseline: same entry, same synthetic provider, but the Host carries no repair policy.
    ws, host, profile = repair_host_files(tmp_path, policy=False)
    counters = Counters()
    transport = Transport([chat_reply(), chat_reply(calls=(), text="baseline done")])
    adapter = build_adapter(provider_config(), transport, counters)
    session = make_session(adapter, ws, host, profile, tmp_path)
    try:
        session.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-a7")
        result = session.execute_loop()
        assert result.outcome.value == "RESPONSE_ENDED" and result.public_text == "baseline done"
        assert len(transport.requests) == 2
        assert len(session.broker.adapters["read_file"].invocations) == 1
        assert identity_events(session) == []
        assert event_sequence(session) == BASELINE_SEQUENCE
        for batch in batch_events(session):
            assert "recovery" not in batch["document"]
    finally:
        session.close()
    # Contrast: the same config with the accepted policy changes only through the gate.
    enabled_base = tmp_path / "enabled"
    enabled_base.mkdir()
    ws2, host2, profile2 = repair_host_files(enabled_base)
    counters2 = Counters()
    transport2 = Transport([chat_reply(), chat_reply(calls=(), text="enabled done")])
    adapter2 = build_adapter(provider_config(), transport2, counters2)
    session2 = make_session(adapter2, ws2, host2, profile2, enabled_base)
    try:
        session2.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-a7")
        result = session2.execute_loop()
        assert result.outcome.value == "RESPONSE_ENDED" and result.public_text == "enabled done"
        assert len(transport2.requests) == 2
        assert len(session2.broker.adapters["read_file"].invocations) == 1
        assert len(identity_events(session2)) == 1
        recovery = batch_events(session2)[0]["document"]["recovery"]
        assert recovery["continuation"]["requirement"] == "NONE"
    finally:
        session2.close()


# ==========================================================================================
# G01 Task 3 slice B (PLAN B1-B8): the real finish intent/result, the unique control
# history and the full wire. Same synthetic discipline as the A matrix: the Core peer is
# the real local 0.5 subprocess, every model reply is a synthetic document, and no
# profile, credential, private data or GUI is ever read.
# ==========================================================================================

from zonghe_runtime.abi import ABIRefusal, ABIRefusalReason
from zonghe_runtime.runtime.model_window import SOURCE_DECLARED, ModelWindow
from zonghe_runtime.runtime.providers import ProviderFailure


def slice_b_dto():
    module = native_repair_dto()
    for name in ("NativeFinishIntentV1", "ModelV2ControlResultV1", "CompleteControlHistoryV1",
                 "build_finish_intent", "build_control_result", "complete_control_history",
                 "finish_refs_digest_of", "result_canonical_bytes", "control_event_detail_bytes",
                 "RESULT_BYTE_LIMIT", "CONTROL_EVENT_BYTE_LIMIT"):
        assert hasattr(module, name), "SLICE-B SEAM ABSENT: runtime/native_repair.py is missing " + name
    return module


def intent_events(session):
    out = []
    for linked in session._log.entries:
        try:
            item = json.loads(linked.entry.detail)
        except (ValueError, TypeError):
            continue
        if isinstance(item, dict) and item.get("event") == "NATIVE_FINISH_INTENT":
            out.append((linked, item))
    return out


def control_result_events(session):
    out = []
    for linked in session._log.entries:
        try:
            item = json.loads(linked.entry.detail)
        except (ValueError, TypeError):
            continue
        if isinstance(item, dict) and item.get("event") == "MODEL_V2_CONTROL_RESULT":
            out.append((linked, item))
    return out


def stop_events(session, reason=None):
    out = []
    for linked in session._log.entries:
        try:
            item = json.loads(linked.entry.detail)
        except (ValueError, TypeError):
            continue
        if isinstance(item, dict) and item.get("event") == "NATIVE_REPAIR_STOP" \
                and (reason is None or item.get("reason") == reason):
            out.append((linked, item))
    return out


def last_cursor(session):
    for linked in reversed(session._log.entries):
        try:
            item = json.loads(linked.entry.detail)
        except (ValueError, TypeError):
            continue
        if isinstance(item, dict) and item.get("event") == "MODEL_V2_CURSOR":
            return item["state"]
    return None


def finish_spy(session):
    """Wrap the real client proposal call: count invocations, keep every answer."""
    real = session.core.propose_finish
    record = {"count": 0, "results": [], "log_len_at_call": []}

    def spy(req, *, authority_epoch):
        record["count"] += 1
        record["log_len_at_call"].append(len(session._log.entries))
        answer = real(req, authority_epoch=authority_epoch)
        record["results"].append(answer)
        return answer

    session.core.propose_finish = spy
    return record


def build_oversized_result(padding):
    from zonghe_runtime.runtime.real_core_client_v05 import NativeFinishResult
    return NativeFinishResult.model_validate({
        "verdict": "MORE_EVIDENCE_REQUIRED", "reason": padding,
        "decided_under_authority_epoch": 1, "evidence_snapshot_hash": "a" * 64,
        "residual_deficit": ["criterion:read-note"], "acceptance_kind": "MECHANICAL_CHECKED",
        "criteria": [{"criterion_id": "read-note", "method": "run_tests", "state": "PENDING",
                      "core_refs": []}],
        "obligations": [{"id": "o1", "kind": "check", "criterion_ids": ["read-note"],
                         "applicable": True, "state": "FAIL", "core_refs": ["core-ref"]}]})


def valid_core_result(reason="Core native acceptance"):
    """A real-shaped MORE_EVIDENCE_REQUIRED answer (the shape Core actually returns)."""
    return build_oversized_result(reason)


def run_to_core_decision(tmp_path, *, protocol="chat_completions", private=False):
    """One read turn, then the exclusive finish turn, on the real local Core."""
    ws, host, profile = repair_host_files(tmp_path, finish=True)
    counters = Counters()
    if protocol == "chat_completions":
        replies = [chat_reply(), chat_reply(calls=(("propose_finish", {"rationale": "synthetic finish"}),))]
        config = provider_config()
    elif protocol == "anthropic_messages":
        blocks = ANTHROPIC_SIGNED if private else []
        replies = [anthropic_reply(blocks=blocks, text="Reading"),
                   anthropic_reply(blocks=blocks, calls=(("propose_finish", {"rationale": "synthetic finish"}),),
                                   text="finishing")]
        config = provider_config(protocol=protocol, continuation_contract="native_private_continuation_v1")
    else:
        blocks = RESPONSES_ENCRYPTED if private else []
        replies = [responses_reply(output=blocks, text="Reading"),
                   responses_reply(output=blocks, calls=(("propose_finish", {"rationale": "synthetic finish"}),),
                                   text="finishing")]
        config = provider_config(protocol=protocol, continuation_contract="native_private_continuation_v1")
    transport = Transport(replies)
    adapter = build_adapter(config, transport, counters)
    session = make_session(adapter, ws, host, profile, tmp_path)
    return session, transport, counters


def reopen_for(session, tmp_path, replies=()):
    counters = Counters()
    config = provider_config(
        protocol=session.model.protocol,
        continuation_contract="native_private_continuation_v1"
        if session.model.protocol != "chat_completions" else "chat_public_history_v1")
    transport = Transport(list(replies))
    adapter = build_adapter(config, transport, counters)
    return make_session(adapter, session.workspace, session.native_host_config,
                        session.permission_profile, tmp_path), transport, counters


def test_b1_real_core_finish_writes_intent_result_and_closes_the_call(tmp_path):
    dto = slice_b_dto()
    session, transport, counters = run_to_core_decision(tmp_path)
    try:
        session.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-b1")
        spy = finish_spy(session)
        result = session.execute_loop()
        assert result.outcome.value == "CORE_DECIDED", result.termination_reason
        assert result.core_decision is not None and not result.core_accepted
        # The real Core answer, wire verdict intact: no HostSnapshot UNKNOWN fabrication.
        assert spy["count"] == 1
        real = spy["results"][0].model_dump(mode="json")
        assert real["verdict"] in ("MORE_EVIDENCE_REQUIRED", "PASS")
        assert result.core_decision.model_dump(mode="json")["verdict"] == real["verdict"]
        assert len(transport.requests) == 2 and counters.credential == 2
        assert len(session.broker.adapters["read_file"].invocations) == 1
        finish_turn = batch_events(session)[-1]["document"]["turn_id"]
        # Ordering: durable intent COMMIT before the one real Core call; the
        # CONTROL_RESULT COMMIT strictly after it.
        intents = intent_events(session)
        controls = control_result_events(session)
        assert len(intents) == 1 and len(controls) == 1
        (intent_link, intent), (control_link, control) = intents[0], controls[0]
        assert intent_link.entry.seq < spy["log_len_at_call"][0] <= control_link.entry.seq
        assert intent_link.entry.actor.value == "runtime" \
            and intent_link.entry.kind.value == "FINISH_PROPOSED"
        assert control_link.entry.actor.value == "core" \
            and control_link.entry.kind.value == "CORE_FINISH_DECISION"
        # The intent binds the real batch, the real action digests and the real refs.
        action = batch_events(session)[-1]["document"]["actions"][0]
        assert intent["batch_id"] == finish_turn and intent["call_id"] == action["call_id"]
        assert intent["arguments_digest"] == action["arguments_digest"]
        assert intent["schema_binding"] == action["schema_binding"]
        assert dto.HEX64_PATTERN.match(intent["finish_refs_digest"])
        assert intent["model_identity_digest"] == \
            identity_events(session)[0]["identity"]["model_identity_digest"]
        assert intent["finish_id"] == dto.finish_id_of(
            run_id=session.run_id, batch_id=intent["batch_id"], call_id=intent["call_id"],
            model_identity_digest=intent["model_identity_digest"],
            arguments_digest=intent["arguments_digest"], schema_binding=intent["schema_binding"],
            finish_refs_digest=intent["finish_refs_digest"])
        # The control result carries the complete eight-field Core answer.
        assert control == dict(event="MODEL_V2_CONTROL_RESULT", version=1,
            finish_id=intent["finish_id"], batch_id=finish_turn, call_id=action["call_id"],
            run_binding_digest=intent["run_binding_digest"],
            model_identity_digest=intent["model_identity_digest"], result=real,
            result_digest=dto.sha256_canonical(real),
            control_result_id=dto.sha256_canonical({"finish_id": intent["finish_id"],
                                                    "result_digest": dto.sha256_canonical(real)}))
        # The adapter history holds the typed control entry with the byte-exact
        # canonical text, and the durable log never grew an ordinary result for
        # the finish call.
        control_entries = [value for kind, value in session.model._history if kind == "control"]
        assert len(control_entries) == 1
        assert control_entries[0].canonical == dto.result_canonical_bytes(real).decode("utf-8")
        ordinary = [item for item in session._log.entries
                    if '"MODEL_V2_TOOL_RESULT"' in item.entry.detail
                    and finish_turn in item.entry.detail]
        assert ordinary == []
        # The cursor completed only after the result was durable.
        assert last_cursor(session)["status"] == "complete"
        assert last_cursor(session)["batch_id"] == finish_turn
    finally:
        session.close()


def _crash_writer(session, point):
    """Arm a still-durable writer that dies at the named finish seam.

    before_intent / after_intent / before_result / after_result: every raised
    cut leaves the previously committed entries durable, exactly like a lost
    process would.
    """
    writer = session._log.append
    state = {"point": point, "seen_result": False}

    def crash(*args, **kwargs):
        detail = kwargs.get("detail", "")
        event = None
        if isinstance(detail, str) and detail.startswith("{"):
            try:
                event = json.loads(detail).get("event")
            except ValueError:
                event = None
        if event == "MODEL_V2_CONTROL_RESULT":
            state["seen_result"] = True
            if state["point"] == "before_result":
                state["point"] = None  # a crash fires once
                raise RuntimeError("SLICEB_CRASH_BEFORE_RESULT")
        if state["point"] == "after_result" and event == "MODEL_V2_CURSOR" and state["seen_result"]:
            state["point"] = None  # a crash fires once
            raise RuntimeError("SLICEB_CRASH_BEFORE_CURSOR")
        if event == "NATIVE_FINISH_INTENT" and state["point"] == "before_intent":
            state["point"] = None  # a crash fires once
            raise RuntimeError("SLICEB_CRASH_BEFORE_INTENT")
        appended = writer(*args, **kwargs)
        if event == "NATIVE_FINISH_INTENT" and state["point"] == "after_intent":
            state["point"] = None  # a crash fires once
            raise RuntimeError("SLICEB_CRASH_AFTER_INTENT")
        return appended

    session._log.append = crash
    return state


def test_b2_four_crash_cuts_recover_with_exact_recall_counts(tmp_path):
    # Cut 1 (before the intent): a fresh execution of the same call.
    session, transport, counters = run_to_core_decision(tmp_path / "cut1")
    try:
        session.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-b2")
        _crash_writer(session, "before_intent")
        with pytest.raises(RuntimeError, match="SLICEB_CRASH_BEFORE_INTENT"):
            session.execute_loop()
        assert intent_events(session) == [] and control_result_events(session) == []
        effects = len(session.broker.adapters["read_file"].invocations)
    finally:
        session.close()
    session2, transport2, counters2 = reopen_for(session, tmp_path / "cut1")
    try:
        session2.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-b2")
        spy = finish_spy(session2)
        result = session2.execute_loop()
        assert result.outcome.value == "CORE_DECIDED"
        assert spy["count"] == 1  # the same call executes once, for the first time
        assert transport2.requests == [] and counters2.credential == 0
        assert len(intent_events(session2)) == 1 and len(control_result_events(session2)) == 1
        # The reopened session runs zero new effects (the old read is never replayed).
        assert session2.broker.adapters["read_file"].invocations == []
    finally:
        session2.close()

    # Cut 2 (intent COMMIT, before Core): the answer is unknown; zero recall.
    session, transport, counters = run_to_core_decision(tmp_path / "cut2")
    try:
        session.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-b2")
        _crash_writer(session, "after_intent")
        with pytest.raises(RuntimeError, match="SLICEB_CRASH_AFTER_INTENT"):
            session.execute_loop()
        assert len(intent_events(session)) == 1 and control_result_events(session) == []
        occupied = session.core.budget_view()["occupied"]
    finally:
        session.close()
    session2, transport2, counters2 = reopen_for(session, tmp_path / "cut2")
    try:
        session2.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-b2")
        spy = finish_spy(session2)
        result = session2.execute_loop()
        assert result.termination_reason == "FINISH_CONTROL_RESULT_UNKNOWN"
        assert result.outcome.value == "STOPPED_FOR_SAFETY"
        assert spy["count"] == 0 and transport2.requests == [] and counters2.credential == 0
        # The reopened session runs zero new effects and spends zero new budget.
        assert session2.broker.adapters["read_file"].invocations == []
        assert session2.core.budget_view()["occupied"]["requests"] == occupied["requests"]
    finally:
        session2.close()

    # Cut 3 (Core answered, result not committed): still unknown; zero recall.
    session, transport, counters = run_to_core_decision(tmp_path / "cut3")
    try:
        session.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-b2")
        spy = finish_spy(session)
        _crash_writer(session, "before_result")
        with pytest.raises(RuntimeError, match="SLICEB_CRASH_BEFORE_RESULT"):
            session.execute_loop()
        assert spy["count"] == 1
        assert len(intent_events(session)) == 1 and control_result_events(session) == []
        occupied = session.core.budget_view()["occupied"]
    finally:
        session.close()
    session2, transport2, counters2 = reopen_for(session, tmp_path / "cut3")
    try:
        session2.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-b2")
        spy2 = finish_spy(session2)
        result = session2.execute_loop()
        assert result.termination_reason == "FINISH_CONTROL_RESULT_UNKNOWN"
        assert spy2["count"] == 0 and transport2.requests == [] and counters2.credential == 0
        assert session2.core.budget_view()["occupied"]["requests"] == occupied["requests"]
    finally:
        session2.close()

    # Cut 4 (result COMMIT, cursor not completed): reuse the one result, advance.
    session, transport, counters = run_to_core_decision(tmp_path / "cut4")
    try:
        session.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-b2")
        spy = finish_spy(session)
        _crash_writer(session, "after_result")
        with pytest.raises(RuntimeError, match="SLICEB_CRASH_BEFORE_CURSOR"):
            session.execute_loop()
        assert spy["count"] == 1
        assert len(control_result_events(session)) == 1
        assert last_cursor(session)["status"] == "pending"
        durable = control_result_events(session)[0][1]
    finally:
        session.close()
    session2, transport2, counters2 = reopen_for(session, tmp_path / "cut4")
    try:
        session2.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-b2")
        spy2 = finish_spy(session2)
        recorded = []
        real_record = session2.model.record_tool_result

        def record_spy(action, text, artifact_id="", **kwargs):
            recorded.append(action.call_id)
            return real_record(action, text, artifact_id, **kwargs)

        session2.model.record_tool_result = record_spy
        result = session2.execute_loop()
        assert result.outcome.value == "CORE_DECIDED"
        assert result.core_decision.model_dump(mode="json") == durable["result"]
        assert spy2["count"] == 0 and transport2.requests == [] and counters2.credential == 0
        # The known result is restored, never recorded a second time.
        assert recorded == [] and len(control_result_events(session2)) == 1
        assert last_cursor(session2)["status"] == "complete"
    finally:
        session2.close()


def test_b3_duplicate_conflicting_and_forged_finish_facts_stop_named(tmp_path):
    dto = slice_b_dto()
    # (a) result durable + cursor complete, resumed: the known recovery adds zero
    # new Core/model/result/effect, and the successor batch carries the lineage.
    session, transport, counters = run_to_core_decision(tmp_path / "resume")
    try:
        session.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-b3")
        finish_spy(session)
        assert session.execute_loop().outcome.value == "CORE_DECIDED"
        finish_turn = batch_events(session)[-1]["document"]["turn_id"]
        control = control_result_events(session)[0][1]
        occupied = session.core.budget_view()["occupied"]
    finally:
        session.close()
    session2, transport2, counters2 = reopen_for(session, tmp_path / "resume",
                                                 replies=[chat_reply(calls=(), text="continued")])
    try:
        session2.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-b3")
        spy2 = finish_spy(session2)
        result = session2.execute_loop()
        assert result.outcome.value == "RESPONSE_ENDED" and result.public_text == "continued"
        assert len(transport2.requests) == 1 and counters2.credential == 1
        assert spy2["count"] == 0
        # The reopened session runs zero new effects; the known recovery adds nothing.
        assert session2.broker.adapters["read_file"].invocations == []
        assert len(intent_events(session2)) == 1 and len(control_result_events(session2)) == 1
        successor = batch_events(session2)[-1]["document"]
        assert successor["turn_id"] != finish_turn
        assert successor["recovery"]["preceding_control_result_id"] == control["control_result_id"]
        assert session2.core.budget_view()["occupied"]["requests"] == occupied["requests"] + 1
    finally:
        session2.close()

    def armed_run(name):
        base = tmp_path / name
        session, transport, counters = run_to_core_decision(base)
        session.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-b3")
        finish_spy(session)
        assert session.execute_loop().outcome.value == "CORE_DECIDED"
        return session, base

    # (b) a second entity result on the same (batch,call) key: conflict.
    session, base = armed_run("dup")
    try:
        finish_turn = batch_events(session)[-1]["document"]["turn_id"]
        call_id = batch_events(session)[-1]["document"]["actions"][0]["call_id"]
        append_event(session, dict(event="MODEL_V2_TOOL_RESULT", call_id=call_id,
                                   content="forged ordinary result", artifact_id="", batch_id=finish_turn))
    finally:
        session.close()
    session2, transport2, counters2 = reopen_for(session, base)
    try:
        session2.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-b3")
        assert session2.execute_loop().termination_reason == "FINISH_CONTROL_CONFLICT"
        assert transport2.requests == [] and counters2.credential == 0
    finally:
        session2.close()

    # (c) a second control result with different content on the same key: conflict.
    session, base = armed_run("diff")
    try:
        intent = intent_events(session)[0][1]
        moved = dict(control_result_events(session)[0][1]["result"])
        moved["reason"] = moved["reason"] + " (tampered)"
        intent_dto = dto.NativeFinishIntentV1.model_validate(
            {k: v for k, v in intent.items() if k not in ("event", "version")})
        tampered = dto.build_control_result(intent_dto, moved)
        append_event(session, dict(event="MODEL_V2_CONTROL_RESULT", **tampered.model_dump(mode="json")))
    finally:
        session.close()
    session2, transport2, counters2 = reopen_for(session, base)
    try:
        session2.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-b3")
        assert session2.execute_loop().termination_reason == "FINISH_CONTROL_CONFLICT"
    finally:
        session2.close()

    # (d) a control result without any committed intent: conflict. The base run
    # is frozen by the pre-intent crash cut, so no durable pause can mask the
    # reducer-level stop.
    base = tmp_path / "orphan"
    session, transport, counters = run_to_core_decision(base)
    try:
        session.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-b3-orphan")
        _crash_writer(session, "before_intent")
        with pytest.raises(RuntimeError, match="SLICEB_CRASH_BEFORE_INTENT"):
            session.execute_loop()
        finish_turn = batch_events(session)[-1]["document"]["turn_id"]
        action = batch_events(session)[-1]["document"]["actions"][0]
        identity = identity_events(session)[0]["identity"]
        # A well-formed DTO for the real batch, but no NATIVE_FINISH_INTENT event.
        synthetic = dto.build_finish_intent(
            run_id=session.run_id, run_binding_digest="a" * 64,
            model_identity_digest=identity["model_identity_digest"],
            batch_document_digest=dto.sha256_canonical(batch_events(session)[-1]["document"]),
            batch_id=finish_turn, action=ModelAction(**action),
            finish_refs_digest=dto.sha256_canonical([]))
        control = dto.build_control_result(synthetic, valid_core_result().model_dump(mode="json"))
        append_event(session, dict(event="MODEL_V2_CONTROL_RESULT", **control.model_dump(mode="json")))
    finally:
        session.close()
    session2, transport2, counters2 = reopen_for(session, base)
    try:
        session2.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-b3-orphan")
        assert session2.execute_loop().termination_reason == "FINISH_CONTROL_CONFLICT"
        assert transport2.requests == []
    finally:
        session2.close()

    # (e) an intent whose action digests do not match the real batch: conflict.
    base = tmp_path / "wrongaction"
    session, transport, counters = run_to_core_decision(base)
    try:
        session.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-b3-wrong")
        _crash_writer(session, "before_intent")
        with pytest.raises(RuntimeError, match="SLICEB_CRASH_BEFORE_INTENT"):
            session.execute_loop()
        finish_turn = batch_events(session)[-1]["document"]["turn_id"]
        action = batch_events(session)[-1]["document"]["actions"][0]
        identity = identity_events(session)[0]["identity"]
        forged = dto.build_finish_intent(
            run_id=session.run_id, run_binding_digest="a" * 64,
            model_identity_digest=identity["model_identity_digest"],
            batch_document_digest=dto.sha256_canonical(batch_events(session)[-1]["document"]),
            batch_id=finish_turn, action=ModelAction(**action),
            finish_refs_digest=dto.sha256_canonical([]))
        forged = forged.model_copy(update={"arguments_digest": "f" * 32})
        append_event(session, dict(event="NATIVE_FINISH_INTENT", **forged.model_dump(mode="json")))
    finally:
        session.close()
    session2, transport2, counters2 = reopen_for(session, base)
    try:
        session2.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-b3-wrong")
        assert session2.execute_loop().termination_reason == "FINISH_CONTROL_CONFLICT"
        assert transport2.requests == []
    finally:
        session2.close()

    # (f) an ordinary TOOL_RESULT grabs the control call before any intent: conflict.
    base = tmp_path / "grab"
    session, transport, counters = run_to_core_decision(base)
    try:
        session.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-b3-grab")
        _crash_writer(session, "before_intent")
        with pytest.raises(RuntimeError, match="SLICEB_CRASH_BEFORE_INTENT"):
            session.execute_loop()
        finish_turn = batch_events(session)[-1]["document"]["turn_id"]
        call_id = batch_events(session)[-1]["document"]["actions"][0]["call_id"]
        append_event(session, dict(event="MODEL_V2_TOOL_RESULT", call_id=call_id,
                                   content="fake stdout", artifact_id="", batch_id=finish_turn))
    finally:
        session.close()
    session2, transport2, counters2 = reopen_for(session, base)
    try:
        session2.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-b3-grab")
        assert session2.execute_loop().termination_reason == "FINISH_CONTROL_CONFLICT"
        assert transport2.requests == []
    finally:
        session2.close()

    # (g) a cursor that claims the finish call was consumed without any result.
    base = tmp_path / "fakecursor"
    session, transport, counters = run_to_core_decision(base)
    try:
        session.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-b3-fake")
        _crash_writer(session, "before_intent")
        with pytest.raises(RuntimeError, match="SLICEB_CRASH_BEFORE_INTENT"):
            session.execute_loop()
        finish_turn = batch_events(session)[-1]["document"]["turn_id"]
        action = batch_events(session)[-1]["document"]["actions"][0]
        identity = identity_events(session)[0]["identity"]
        forged = dto.build_finish_intent(
            run_id=session.run_id, run_binding_digest="a" * 64,
            model_identity_digest=identity["model_identity_digest"],
            batch_document_digest=dto.sha256_canonical(batch_events(session)[-1]["document"]),
            batch_id=finish_turn, action=ModelAction(**action),
            finish_refs_digest=dto.sha256_canonical([]))
        append_event(session, dict(event="NATIVE_FINISH_INTENT", **forged.model_dump(mode="json")))
        cursor = last_cursor(session)
        cursor.update(batch_id=finish_turn, cursor=1, status="complete", invocation_id="")
        append_event(session, dict(event="MODEL_V2_CURSOR", state=cursor))
    finally:
        session.close()
    session2, transport2, counters2 = reopen_for(session, base)
    try:
        session2.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-b3-fake")
        assert session2.execute_loop().termination_reason == "FINISH_CONTROL_RESULT_UNKNOWN"
        assert transport2.requests == [] and counters2.credential == 0
    finally:
        session2.close()


def test_b4_caps_stop_named_without_partial_results(tmp_path):
    dto = slice_b_dto()
    # The exact UTF-8 byte boundary is measured on canonical bytes, never chars.
    base = valid_core_result().model_dump(mode="json")
    overhead = len(dto.result_canonical_bytes(base)) - len(base["reason"].encode("utf-8"))
    exact = valid_core_result("x" * (dto.RESULT_BYTE_LIMIT - overhead))
    assert len(dto.result_canonical_bytes(exact.model_dump(mode="json"))) == dto.RESULT_BYTE_LIMIT
    over = valid_core_result("x" * (dto.RESULT_BYTE_LIMIT - overhead + 1))
    assert len(dto.result_canonical_bytes(over.model_dump(mode="json"))) == dto.RESULT_BYTE_LIMIT + 1
    # Multi-byte and escaped content count as UTF-8 bytes.
    multi = valid_core_result('汉"\\' * 100)
    assert len(dto.result_canonical_bytes(multi.model_dump(mode="json"))) > len(multi.reason)
    # The event-detail threshold is its own stop on the exact serialized detail.
    detail = dict(event="MODEL_V2_CONTROL_RESULT", version=1, result={"padding": "x" * 98304})
    assert len(dto.control_event_detail_bytes(detail)) > dto.CONTROL_EVENT_BYTE_LIMIT
    # End to end: an over-limit real result stops named, keeps the intent, writes
    # no result at all, and recovery stays a lost-result UNKNOWN with zero recall.
    session, transport, counters = run_to_core_decision(tmp_path)
    try:
        session.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-b4")
        session.core.propose_finish = lambda req, *, authority_epoch: build_oversized_result(
            "汉" * (dto.RESULT_BYTE_LIMIT))
        result = session.execute_loop()
        assert result.termination_reason == "CONTROL_RESULT_LIMIT"
        assert result.outcome.value == "STOPPED_FOR_SAFETY"
        assert control_result_events(session) == []
        assert len(intent_events(session)) == 1
        assert stop_events(session, "CONTROL_RESULT_LIMIT")
        assert last_cursor(session)["status"] == "pending"
    finally:
        session.close()
    session2, transport2, counters2 = reopen_for(session, tmp_path)
    try:
        session2.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-b4")
        result = session2.execute_loop()
        assert result.termination_reason == "FINISH_CONTROL_RESULT_UNKNOWN"
        assert transport2.requests == [] and counters2.credential == 0
        assert control_result_events(session2) == []
    finally:
        session2.close()


def test_b5_wire_window_stops_before_credential_without_budget_growth(tmp_path):
    dto = slice_b_dto()

    def core_decided(name):
        session, transport, counters = run_to_core_decision(tmp_path / name)
        try:
            session.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-b5")
            assert session.execute_loop().outcome.value == "CORE_DECIDED"
        finally:
            session.close()
        return session

    session = core_decided("measure")
    # Measure the exact resume wire once with an unbounded input budget.
    session2, transport2, counters2 = reopen_for(session, tmp_path / "measure",
                                                 replies=[chat_reply(calls=(), text="continued")])
    try:
        session2.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-b5")
        session2.model.max_input_bytes = 8 << 20
        assert session2.execute_loop().outcome.value == "RESPONSE_ENDED"
        wire = transport2.requests[0].body
        control = control_result_events(session2)[0][1]
        canonical = dto.result_canonical_bytes(control["result"]).decode("utf-8")
        # The full answer rode the wire: byte-exact inside the tool message.
        assert canonical in wire_tool_contents(wire)
        wire_len = len(wire)
        assert wire_len > 2048  # beyond the ordinary preview budget, still unpreviewed
    finally:
        session2.close()
    # A fresh identical run, input budget exactly the measured wire: the complete
    # control group rides whole.
    session3, transport3, counters3 = reopen_for(core_decided("exact"), tmp_path / "exact",
                                                 replies=[chat_reply(calls=(), text="continued")])
    try:
        session3.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-b5")
        session3.model.max_input_bytes = wire_len
        result = session3.execute_loop()
        assert result.outcome.value == "RESPONSE_ENDED"
        assert len(transport3.requests[0].body) == wire_len
    finally:
        session3.close()
    # One byte short on a fresh identical run: named stop, zero credential, zero
    # transport, no budget growth.
    session4, transport4, counters4 = reopen_for(core_decided("short"), tmp_path / "short",
                                                 replies=[chat_reply(calls=(), text="must not be requested")])
    try:
        session4.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-b5")
        session4.model.max_input_bytes = wire_len - 1
        with pytest.raises(ProviderFailure, match="CONTROL_RESULT_INPUT_LIMIT"):
            session4.execute_loop()
        assert transport4.requests == [] and counters4.credential == 0
        assert session4.model.max_input_bytes == wire_len - 1
    finally:
        session4.close()
    # A declared window that cannot hold the control group: named stop, zero transport.
    session5, transport5, counters5 = reopen_for(core_decided("window"), tmp_path / "window",
                                                 replies=[chat_reply(calls=(), text="must not be requested")])
    try:
        session5.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-b5")
        session5.model.window = ModelWindow(context_window_tokens=256, output_reserve_tokens=128,
                                            source=SOURCE_DECLARED)
        with pytest.raises(ProviderFailure, match="CONTROL_RESULT_WINDOW_LIMIT"):
            session5.execute_loop()
        assert transport5.requests == [] and counters5.credential == 0
    finally:
        session5.close()


def dto_canonical(result):
    from zonghe_runtime.runtime import native_repair
    return native_repair.result_canonical_bytes(result)


def wire_tool_contents(body):
    """The decoded tool-result contents of one captured request body."""
    document = json.loads(body)
    contents = []
    for message in document.get("messages", []):
        if message.get("role") == "tool":
            contents.append(message.get("content"))
        if isinstance(message.get("content"), list):
            for part in message["content"]:
                if isinstance(part, dict) and "tool_use_id" in part:
                    contents.append(part.get("content"))
    for item in document.get("input", []):
        if isinstance(item, dict) and item.get("type") == "function_call_output":
            contents.append(item.get("output"))
    return contents


def test_b6_three_protocols_pair_the_real_call_with_the_real_result(tmp_path):
    dto = slice_b_dto()
    cases = [
        ("chat_completions", False),
        ("anthropic_messages", True),
        ("openai_responses", True),
    ]
    for index, (protocol, private) in enumerate(cases):
        base = tmp_path / ("case-%d" % index)
        session, transport, counters = run_to_core_decision(base, protocol=protocol, private=private)
        try:
            session.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-b6")
            spy = finish_spy(session)
            result = session.execute_loop()
            assert result.outcome.value == "CORE_DECIDED", (protocol, result.termination_reason)
            assert spy["count"] == 1
            control = control_result_events(session)[0][1]
            canonical = dto.result_canonical_bytes(control["result"]).decode("utf-8")
            call_id = control["call_id"]
            # The finish turn's own request carried the private continuation of
            # the private protocols; nothing private ever reached durable state.
            if private:
                marker = (SIGNATURE_MARKER if protocol == "anthropic_messages" else ENCRYPTED_MARKER)
                assert marker in transport.requests[-1].body.decode("utf-8")
                assert not durable_marker_leak(session, marker)
            # The successor request is the same-process continuation on the
            # still-open session: the private protocols keep their required
            # in-memory capture (a restart would be the A6 stop, covered there),
            # and the control group rides whole before the successor batch
            # acknowledges it.
            final = (chat_reply(calls=(), text="continued") if protocol == "chat_completions"
                     else anthropic_reply(calls=(), text="continued")
                     if protocol == "anthropic_messages" else responses_reply(calls=(), text="continued"))
            transport.replies.append(final)
            result2 = session.execute_loop()
            assert result2.outcome.value == "RESPONSE_ENDED", (protocol, result2.termination_reason)
            successor = batch_events(session)[-1]["document"]
            assert successor["recovery"]["preceding_control_result_id"] == control["control_result_id"]
            # The successor request pairs the ORIGINAL assistant finish call with
            # the one real Core result, on the protocol's own id field, whole.
            body = transport.requests[-1].body.decode("utf-8")
            if protocol == "chat_completions":
                assert '"tool_call_id":"%s"' % call_id in body
                assert '"id":"%s"' % call_id in body
                assert '"role":"tool"' in body
            elif protocol == "anthropic_messages":
                assert '"tool_use_id":"%s"' % call_id in body
                assert '"id":"%s","name":"propose_finish"' % call_id in body
                assert '"tool_result"' in body
            else:
                assert '"call_id":"%s"' % call_id in body
                assert '"function_call_output"' in body
            assert wire_tool_contents(body.encode("utf-8")).count(canonical) == 1
            assert "[WIRE_PREVIEW_TRUNCATED" not in body
        finally:
            session.close()


def test_b7_no_legal_core_answer_leaves_the_call_open_and_never_fabricates(tmp_path):
    scenarios = [
        ("refusal", lambda core: ABIRefusal(reason=ABIRefusalReason.AUTHORITY_STALE,
                                            detail="synthetic refusal")),
        ("ipc", lambda core: (_ for _ in ()).throw(RuntimeError("synthetic IPC loss"))),
        ("none", lambda core: None),
        ("incomplete", lambda core: SimpleNamespace(verdict="PASS")),
    ]
    for index, (name, behavior) in enumerate(scenarios):
        base = tmp_path / ("case-%d" % index)
        session, transport, counters = run_to_core_decision(base)
        try:
            session.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-b7")
            if name == "refusal":
                answer = behavior(None)
                session.core.propose_finish = lambda req, *, authority_epoch, _a=answer: _a
            else:
                original = session.core.propose_finish

                def broken(req, *, authority_epoch, _b=behavior, _o=original):
                    return _b(_o)

                session.core.propose_finish = broken
            acceptance_calls = []
            session.core.acceptance_status = lambda: acceptance_calls.append(1) or (
                _ for _ in ()).throw(AssertionError("acceptance_status must never be consulted"))
            result = session.execute_loop()
            if name == "refusal":
                assert result.termination_reason == "NATIVE_REPAIR_STOP:FINISH_CORE_REFUSED"
                assert stop_events(session, "FINISH_CORE_REFUSED")
            else:
                assert result.termination_reason == "FINISH_CONTROL_RESULT_UNKNOWN", \
                    (name, result.termination_reason)
            # No control result, no closed call, no fabricated answer.
            assert control_result_events(session) == []
            assert len(intent_events(session)) == 1
            assert last_cursor(session)["status"] == "pending"
            assert acceptance_calls == []
            intent = intent_events(session)[0][1]
        finally:
            session.close()
        # The intent survives; recovery never re-asks Core and never binds the
        # current receipt to the original call.
        session2, transport2, counters2 = reopen_for(session, base)
        try:
            session2.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-b7")
            spy = finish_spy(session2)
            acceptance_calls2 = []
            session2.core.acceptance_status = lambda: acceptance_calls2.append(1) or (
                _ for _ in ()).throw(AssertionError("recovery must not call acceptance_status"))
            result2 = session2.execute_loop()
            # A latched refusal repeats its named stop; every other lost answer
            # stays a lost-result UNKNOWN. Either way: zero Core recall, zero
            # model request, zero credential, and the original intent preserved.
            expected = ("NATIVE_REPAIR_STOP:FINISH_CORE_REFUSED" if name == "refusal"
                        else "FINISH_CONTROL_RESULT_UNKNOWN")
            assert result2.termination_reason == expected, (name, result2.termination_reason)
            assert spy["count"] == 0 and transport2.requests == [] and counters2.credential == 0
            assert intent_events(session2)[0][1] == intent
            assert acceptance_calls2 == []
        finally:
            session2.close()


def test_b8_latched_refusal_survives_restart_without_recalls(tmp_path):
    session, transport, counters = run_to_core_decision(tmp_path)
    try:
        session.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-b8")
        session.core.propose_finish = lambda req, *, authority_epoch: ABIRefusal(
            reason=ABIRefusalReason.AUTHORITY_STALE, detail="synthetic refusal")
        result = session.execute_loop()
        assert result.termination_reason == "NATIVE_REPAIR_STOP:FINISH_CORE_REFUSED"
        intent = intent_events(session)[0][1]
        assert last_cursor(session)["status"] == "pending"
    finally:
        session.close()
    # Fresh reopen, twice: the latched stop repeats; zero Core recall, zero model.
    for round_index in range(2):
        session2, transport2, counters2 = reopen_for(session, tmp_path)
        try:
            session2.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-b8")
            spy = finish_spy(session2)
            result2 = session2.execute_loop()
            assert result2.termination_reason == "NATIVE_REPAIR_STOP:FINISH_CORE_REFUSED", round_index
            assert spy["count"] == 0 and transport2.requests == [] and counters2.credential == 0
            assert intent_events(session2)[0][1] == intent
            assert control_result_events(session2) == []
            assert len(stop_events(session2, "FINISH_CORE_REFUSED")) == 1
            assert last_cursor(session2)["status"] == "pending"
        finally:
            session2.close()
    # The no-stop path is unaffected: an identical run without the refusal proceeds.
    session3, transport3, counters3 = run_to_core_decision(tmp_path / "nostop")
    try:
        session3.open(spec_ref="T-G01-RECOVERY", idempotency_key="g01-b8-nostop")
        assert session3.execute_loop().outcome.value == "CORE_DECIDED"
        assert len(control_result_events(session3)) == 1
    finally:
        session3.close()
