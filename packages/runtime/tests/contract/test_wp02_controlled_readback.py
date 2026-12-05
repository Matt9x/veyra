"""WP02 controlled readback repair. No process/network/provider is executed."""
import base64
import hashlib
import io
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from zonghe_runtime.runtime.action import ActionProposal
from zonghe_runtime.runtime.artifacts import ArtifactStore
from zonghe_runtime.runtime.loop import RuntimeLoop
from zonghe_runtime.runtime.native_commands import NativeCommandAdapter, NativeCommandConfig
from zonghe_runtime.runtime.native_process import settle_native_process
from zonghe_runtime.runtime.real_core_client_v05 import HostProcessResult
from zonghe_runtime.runtime.tool_args import ToolCallArgs
from zonghe_runtime.runtime.tools import ToolInvocation


@pytest.fixture(autouse=True)
def forbid_external_effects(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[3] / "core" / "tests"))
    def forbidden(*args, **kwargs):
        raise AssertionError("WP02 fixture forbids external processes/network")
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    import socket
    monkeypatch.setattr(socket, "create_connection", forbidden)


class FixtureCore:
    """Narrow producer fact sink, not the authorization used by consumer tests."""
    protocol = "ZR-ABI/0.5"
    def __init__(self, invocation_id):
        self._tool_budgets = {invocation_id: SimpleNamespace(reservation_id="fixture-reservation")}
        self.registered = {}
    def host_register_artifact(self, **values):
        self.registered[values["artifact_id"]] = dict(values)
        return SimpleNamespace(artifact_id=values["artifact_id"])
    def host_submit_process_result(self, **values):
        return HostProcessResult(process_result_id="fixture-process", run_id="fixture-run",
            invocation_id=values["invocation_id"], reservation_id="fixture-reservation",
            state="KNOWN" if values["capture_complete"] else "UNKNOWN", scope_state="UNPROVEN", verification_source="HOST_ATTESTED",
            output_bytes=1, owner_epoch=1, engine_generation=1, effect_closed=values["capture_complete"])
    def settle_tool_usage(self, *args, actual=None, **kwargs):
        return SimpleNamespace(outcome_certainty="known" if actual is not None else "unknown", overrun=False)


def install_fixture_tree(monkeypatch, stdout, stderr=b""):
    from zonghe_runtime.runtime import native_commands
    class Tree:
        ownership_mechanism = "windows_job"  # Typed fixture receipt only; no OS handle is created.
        def _start(self, *args, **kwargs):
            self._process = SimpleNamespace(stdin=io.BytesIO(), stdout=io.BytesIO(stdout),
                stderr=io.BytesIO(stderr), pid=4242, poll=lambda: 0)
        def reclaim_owned(self):
            return True
        def receipt(self):
            return "FIXTURE_ONLY"
    monkeypatch.setattr(native_commands, "_OwnedProcessTree", Tree)


def captured_command(tmp_path, monkeypatch, stdout, stderr=b"", max_output=65536):
    install_fixture_tree(monkeypatch, stdout, stderr)
    adapter = NativeCommandAdapter(workspace_root=tmp_path,
        config=NativeCommandConfig(executables=(("python", str(Path(sys.executable).resolve())),),max_output_bytes=max_output))
    arguments = ToolCallArgs(args={"argv": ["python", "-I"], "cwd": ".", "timeout_s": 1})
    outcome = adapter.invoke(ToolInvocation("fixture-attempt", "run_command", arguments.digest, arguments.args))
    attempt = SimpleNamespace(attempt_id="fixture-attempt",
        proposal=ActionProposal(tool_id="run_command", args_digest=arguments.digest, call=arguments),
        identity=SimpleNamespace(body_digest=lambda: "fixture-original-binding"),
        effect_class=SimpleNamespace(value="NON_IDEMPOTENT_COMMAND"))
    dispatch = SimpleNamespace(attempt=attempt, refused_before_start=False,
        observation=SimpleNamespace(payload=outcome.payload, verdict=SimpleNamespace(value="SUCCEEDED"),
                                    affected_paths=()),
        known=True, read_result=None)
    return adapter, dispatch


def test_actual_producer_full_capture_reaches_loop_and_wire_pointer(tmp_path, monkeypatch):
    raw = b"HEAD\n" + b"x" * 5000 + "中间诊断".encode() + b"y" * 5000 + b"\nTAIL"
    adapter, dispatch = captured_command(tmp_path, monkeypatch, raw, b"stderr")
    assert "中间诊断" not in dispatch.observation.payload
    assert adapter.last_capture.stdout == raw
    core = FixtureCore("fixture-run:call:1")
    loop = RuntimeLoop.__new__(RuntimeLoop)
    loop.core = core
    loop.broker = SimpleNamespace(adapters={"run_command": adapter}, budget_core=core)
    loop.artifacts = ArtifactStore(root=tmp_path / "artifacts")
    records = []
    log = SimpleNamespace(append=lambda **values: records.append(values))
    loop._settle_to_core(dispatch, invocation_id="fixture-run:call:1", epoch=1, log=log, wall_time=0)
    assert core.registered, json.dumps(records, default=str)
    published = loop._capture_output(dispatch, invocation_id="fixture-run:call:1")
    assert isinstance(published, tuple) and len(published) == 2, "publish registered full-stream refs, not preview"
    source = published[0]
    assert source["artifact_id"] == "process:fixture-run:call:1:stdout"
    assert source["sha256"] == hashlib.sha256(raw).hexdigest()
    assert source["capture_complete"] is True
    assert source["captured_bytes"] == len(raw)
    assert core.registered[source["artifact_id"]]["stream"] == "stdout"
    from zonghe_runtime.runtime.artifact_readback import append_readback_pointers
    from zonghe_runtime.runtime.native_model import _wire_preview
    payload = append_readback_pointers(dispatch.observation.payload, published)
    shown = _wire_preview(payload, source["artifact_id"])
    assert source["artifact_id"] in shown
    assert "process:fixture-run:call:1:stderr" in shown


def test_failed_registration_never_publishes_readback_pointer(tmp_path, monkeypatch):
    adapter, dispatch = captured_command(tmp_path, monkeypatch, b"x" * 6000)
    core = FixtureCore("fixture-run:call:2")
    def failed(**kwargs):
        raise OSError("fixture registration failed")
    core.host_register_artifact = failed
    loop = RuntimeLoop.__new__(RuntimeLoop)
    loop.core = core
    loop.broker = SimpleNamespace(adapters={"run_command": adapter}, budget_core=core)
    loop.artifacts = ArtifactStore(root=tmp_path / "artifacts")
    loop._settle_to_core(dispatch, invocation_id="fixture-run:call:2", epoch=1,
        log=SimpleNamespace(append=lambda **values: None), wall_time=0)
    assert loop._capture_output(dispatch, invocation_id="fixture-run:call:2") == ()






# The transport below calls actual Core production dispatch in this pytest process.
# It never returns an invented permission or starts the stdio peer.
from zonghe_runtime.runtime.real_core_client_v05 import RealCoreClientV05 as _V05


class InProcessClient(_V05):
    def __init__(self, peer, bound):
        import threading
        self.peer = peer
        self._run_id = bound["run_id"]
        self.task_id, self.holder = peer.spec.task_id, bound["holder"]
        self.owner_epoch, self.authority_revision, self.engine_generation = 1, 1, 1
        self._host_spec_ref = peer.config["spec_ref"]
        self._host_check_profiles = {}
        self._approval_capability = "a"*64
        self._tool_budgets = {}
        self._tool_arguments = {}
        self._effect_results = {}
        self._process_results = {}
        self._mcp_results = {}
        self._mcp_running = set()
        self._running_jobs = set()
        self._permission_refused = set()
        self._authorized_invocations = set()
        self._verification_demands = {}
        self._verification_members = {}
        self._verification_phase = None
        self.verification_phase_version = None
        self._lock = threading.RLock()
    def _rpc_document(self, operation, payload, epoch):
        from veritas.durable_authority import AuthorityRefused
        try:
            result = self.peer.dispatch(operation, payload, epoch)
        except AuthorityRefused as exc:
            return dict(ok=False, refusal=dict(code=exc.code, detail=exc.detail or ""))
        return dict(ok=True, result=result)
    def close(self):
        return 0


def composed_session(tmp_path, monkeypatch, enabled=True, commands=False):
    from test_wp02_public_readback import build_peer
    from zonghe_runtime.runtime import real_core_client_v05
    from zonghe_runtime.runtime.session import RuntimeSession
    from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
    from zonghe_runtime.runtime.native_model import NativeModelAdapter
    from zonghe_runtime.runtime.providers import ProviderSpec
    peer,bound,artifacts=build_peer(tmp_path,enabled,commands=True)
    client=InProcessClient(peer,bound)
    monkeypatch.setattr(real_core_client_v05,"RealCoreClientV05",lambda **kwargs: client)
    host=tmp_path/"fixture-host.json"
    host.write_text(json.dumps(peer.config),encoding="utf-8")
    class OfflineOnly:
        def send(self,*args,**kwargs):
            raise AssertionError("No model HTTP allowed in this composition test")
    model=NativeModelAdapter(ProviderSpec(provider_id="fixture",model="fixture",
        base_url="https://example.invalid",api_key_env="UNUSED",streaming=False),
        transport=OfflineOnly(),credential_resolver=lambda _: "")
    core_lane=Path(__import__("veritas").__file__).resolve().parents[2]
    runtime_lane=Path(__import__("zonghe_runtime").__file__).resolve().parents[2]
    session=RuntimeSession(core_root=core_lane,workspace=Path(peer.spec.repo_root),
        meta_root=tmp_path/"fixture-runtime-meta",runtime_root=runtime_lane,
        run_home=tmp_path/"fixture-runtime-state",run_id=bound["run_id"],native_host_config=host,
        model=model,use_workspace_catalogue=True,allow_unsafe_workspace=True,
        artifacts=ArtifactStore(root=artifacts),
        native_command_config=NativeCommandConfig(executables=(("python",str(Path(sys.executable).resolve())),),max_timeout_s=5) if commands else None,
        model_request_bounds=ResourceBounds(requests=1,tool_calls=0,tokens=20,output_bytes=65536,wall_seconds=10),
        tool_call_bounds=ResourceBounds(requests=0,tool_calls=1,tokens=0,output_bytes=65536,wall_seconds=10))
    return peer,bound,artifacts,session


def test_real_session_catalog_default_off(tmp_path,monkeypatch):
    peer,bound,artifacts,session=composed_session(tmp_path,monkeypatch,False)
    try:
        assert "read_artifact" not in session.registry.declared_ids()
        assert not session.model_manifest().get("read_artifact").callable_now
    finally:
        session.close()
        peer.close()


def test_enabled_real_session_broker_core_settlement_and_wire(tmp_path,monkeypatch):
    from test_wp02_public_readback import source, PUBLIC_ARTIFACT
    from zonghe_runtime.runtime.log import ExecutionLog
    from zonghe_runtime.runtime.native_model import _wire_preview
    peer,bound,artifacts,session=composed_session(tmp_path,monkeypatch)
    try:
        assert "read_artifact" in session.registry.declared_ids(), "actual enabled Session must register the adapter"
        source(peer,bound,artifacts,text="HEAD " + "x"*5000 + "中间诊断" + "y"*5000 + " TAIL",
               artifact_id=PUBLIC_ARTIFACT, store=session.artifacts)
        recovered=bytearray()
        offset=0
        number=0
        wire_pages=[]
        while True:
            number+=1
            arguments=ToolCallArgs(args=dict(artifact_id=PUBLIC_ARTIFACT,offset=offset,limit=512))
            invocation=bound["run_id"]+":readback:"+str(number)
            log=ExecutionLog(run_id=bound["run_id"], start_wall_time=0)
            dispatch=session.broker.dispatch(proposal=ActionProposal(tool_id="read_artifact",
                args_digest=arguments.digest,call=arguments),attempt_id="page-"+str(number),
                invocation_id=invocation,authority_epoch=1,log=log,wall_time=0)
            assert not dispatch.refused_before_start
            assert json.loads(dispatch.observation.payload)["status"] == "OK", dispatch.observation.payload
            loop=RuntimeLoop.__new__(RuntimeLoop)
            loop.core=session.core
            loop.core_named_criteria=()
            loop.broker=session.broker
            loop.artifacts=session.artifacts
            loop._settle_to_core(dispatch,invocation_id=invocation,epoch=1,log=log,wall_time=0)
            assert loop._last_core_settlement_known, "Core must validate each exact delivered page"
            payload=dispatch.observation.payload
            assert _wire_preview(payload,PUBLIC_ARTIFACT)==payload, "bounded page fits final wire budget"
            # Inspect the actual final wire, not the store/history argument.
            from zonghe_runtime.runtime.model_turns import ModelAction, ModelTurnResult, ModelUsage, TurnTermination, descriptor_binding
            descriptor=session.model_manifest().get("read_artifact")
            action=ModelAction("page-call","read_artifact",arguments.args,arguments.digest,
                descriptor_binding(descriptor,session.registry.get("read_artifact")))
            batch=ModelTurnResult("page-batch","chat_completions",TurnTermination.ACTIONS,
                actions=(action,),usage=ModelUsage(total_tokens=1))
            session.model.restore_history([("assistant",batch)])
            session.model.record_tool_result(action,payload,PUBLIC_ARTIFACT)
            request=session.model._request("fixture-only context",session.model._view()[0])
            delivered=[m for m in json.loads(request.body)["messages"] if m["role"]=="tool"][0]["content"]
            assert delivered == payload
            page=json.loads(delivered)
            assert page["encoding"] == "utf-8", "valid text must reach the model as readable text"
            wire_pages.append(delivered)
            recovered.extend(page["content"].encode("utf-8"))
            offset=page["next_offset"]
            if not page["more"]:
                break
        assert b"HEAD" in recovered and "中间诊断".encode() in recovered and b"TAIL" in recovered
        assert any("中间诊断" in text for text in wire_pages)
        assert "read_artifact" in {x["name"] for x in session.model._view()[0].model_schema()}
        assert session.core.budget_view()["occupied"]["tool_calls"]==number+1
    finally:
        session.close()
        peer.close()


def test_core_denial_prevents_enabled_adapter_invocation(tmp_path,monkeypatch):
    from zonghe_runtime.runtime.log import ExecutionLog
    peer,bound,artifacts,session=composed_session(tmp_path,monkeypatch)
    try:
        assert "read_artifact" in session.registry.declared_ids()
        adapter=session.broker.adapters["read_artifact"]
        args=ToolCallArgs(args=dict(artifact_id="mcp-raw:private",offset=0,limit=100))
        result=session.broker.dispatch(proposal=ActionProposal(tool_id="read_artifact",
            args_digest=args.digest,call=args),attempt_id="private-attempt",
            invocation_id=bound["run_id"]+":private",authority_epoch=1,log=ExecutionLog(run_id=bound["run_id"], start_wall_time=0),wall_time=0)
        assert result.refused_before_start and adapter.invocations==[]
    finally:
        session.close()
        peer.close()


def test_disabled_capture_marker_does_not_advertise_hidden_tool():
    from zonghe_runtime.runtime.artifact_readback import append_readback_pointers
    from zonghe_runtime.runtime.native_model import _wire_preview
    sources=(dict(artifact_id="process:fixture-run:call:stdout",stream="stdout",
        sha256="a"*64,captured_bytes=10000,capture_complete=True),)
    shown=_wire_preview(append_readback_pointers("x"*6000,sources),sources[0]["artifact_id"])
    assert "READBACK_DISABLED" in shown
    assert "use read_artifact" not in shown


@pytest.mark.parametrize("binary", [False, True])
def test_actual_command_capture_core_registration_and_model_readback(tmp_path, monkeypatch, binary):
    from zonghe_runtime.runtime.log import ExecutionLog
    from zonghe_runtime.runtime.artifact_readback import append_readback_pointers
    from zonghe_runtime.runtime.native_model import _wire_preview
    raw=(b"HEAD\xff\x00"+b"x"*5000+b"\x80MID"+b"z"*5000+b"TAIL" if binary else
         b"HEAD\n"+b"x"*5000+"中间原始诊断".encode()+b"z"*5000+b"TAIL")
    install_fixture_tree(monkeypatch, raw, b"stderr")
    peer,bound,artifacts,session=composed_session(tmp_path,monkeypatch,commands=True)
    try:
        session.open(spec_ref=peer.spec.task_id,idempotency_key="fixture-open")
        arguments=ToolCallArgs(args=dict(argv=["python","-I"],cwd=".",timeout_s=1))
        invocation=bound["run_id"]+":command"
        proposal=ActionProposal(tool_id="run_command",args_digest=arguments.digest,call=arguments)
        log=ExecutionLog(run_id=bound["run_id"],start_wall_time=0)
        initial=session.broker.dispatch(proposal=proposal,attempt_id="command-pending",
            invocation_id=invocation,authority_epoch=1,log=log,wall_time=0)
        assert initial.refused_before_start
        ticket=session.core.pending_approval_for(invocation)
        assert ticket is not None and ticket.status=="PENDING"
        # Synthetic fixture-only owner decision. Never a real user approval.
        session.core.host_decide_approval(ticket.request_id,decision="allow")
        dispatch=session.broker.dispatch(proposal=proposal,attempt_id="command-started",
            invocation_id=invocation,authority_epoch=1,log=log,wall_time=0)
        assert not dispatch.refused_before_start
        assert "中间原始诊断" not in dispatch.observation.payload
        loop=RuntimeLoop.__new__(RuntimeLoop)
        loop.core=session.core;loop.broker=session.broker;loop.artifacts=session.artifacts
        loop.core_named_criteria=()
        loop._settle_to_core(dispatch,invocation_id=invocation,epoch=1,log=log,wall_time=0)
        assert loop._last_core_settlement_known
        refs=loop._capture_output(dispatch,invocation_id=invocation)
        assert len(refs)==2 and refs[0]["captured_bytes"]==len(raw)
        marker=_wire_preview(append_readback_pointers(dispatch.observation.payload,refs,enabled=True),refs[0]["artifact_id"])
        assert "READBACK_AVAILABLE_REQUIRES_CORE_AUTH" in marker
        assert refs[0]["artifact_id"] in marker
        recovered=bytearray();offset=0;number=0;wire_pages=[]
        while True:
            number+=1
            args=ToolCallArgs(args=dict(artifact_id=refs[0]["artifact_id"],offset=offset,limit=512))
            read_inv=bound["run_id"]+":rawpage:"+str(number)
            read=session.broker.dispatch(proposal=ActionProposal(tool_id="read_artifact",
                args_digest=args.digest,call=args),attempt_id="rawpage-"+str(number),
                invocation_id=read_inv,authority_epoch=1,log=log,wall_time=0)
            assert not read.refused_before_start
            loop._settle_to_core(read,invocation_id=read_inv,epoch=1,log=log,wall_time=0)
            assert loop._last_core_settlement_known
            from zonghe_runtime.runtime.model_turns import ModelAction,ModelTurnResult,ModelUsage,TurnTermination,descriptor_binding
            descriptor=session.model_manifest().get("read_artifact")
            action=ModelAction("rawpage-call","read_artifact",args.args,args.digest,
                descriptor_binding(descriptor,session.registry.get("read_artifact")))
            session.model.restore_history([("assistant",ModelTurnResult("rawpage-batch","chat_completions",
                TurnTermination.ACTIONS,actions=(action,),usage=ModelUsage(total_tokens=1)))])
            session.model.record_tool_result(action,read.observation.payload,refs[0]["artifact_id"])
            wire=session.model._request("fixture context",session.model._view()[0])
            delivered=[m for m in json.loads(wire.body)["messages"] if m["role"]=="tool"][0]["content"]
            assert delivered==read.observation.payload
            page=json.loads(delivered);wire_pages.append(delivered)
            fragment=(base64.b64decode(page["content_base64"]) if binary else page["content"].encode("utf-8"))
            assert page["encoding"]==("base64" if binary else "utf-8")
            assert page["next_offset"]-page["offset"]==len(fragment)
            assert hashlib.sha256(fragment).hexdigest()==page["page_sha256"]
            recovered.extend(fragment);offset=page["next_offset"]
            if not page["more"]:break
        assert bytes(recovered)==raw
        if not binary:assert any("中间原始诊断" in text for text in wire_pages)
    finally:
        session.close()
        peer.close()


def test_partial_command_capture_never_claims_original_complete(tmp_path,monkeypatch):
    adapter,dispatch=captured_command(tmp_path,monkeypatch,b"x"*10000,max_output=100)
    core=FixtureCore("fixture-run:partial")
    loop=RuntimeLoop.__new__(RuntimeLoop);loop.core=core
    loop.broker=SimpleNamespace(adapters={"run_command":adapter},budget_core=core)
    loop.artifacts=ArtifactStore(root=tmp_path/"artifacts")
    loop._settle_to_core(dispatch,invocation_id="fixture-run:partial",epoch=1,
        log=SimpleNamespace(append=lambda **values:None),wall_time=0)
    refs=loop._capture_output(dispatch,invocation_id="fixture-run:partial")
    assert refs and not refs[0]["capture_complete"] and refs[0]["captured_bytes"]<=100
    assert not loop._last_core_settlement_known


def test_disk_failure_does_not_publish_public_fullstream_pointer(tmp_path,monkeypatch):
    from zonghe_runtime.runtime.raw_artifacts import TypedRawArtifactStorage
    adapter,dispatch=captured_command(tmp_path,monkeypatch,b"x"*10000)
    def failed(*args,**kwargs):
        raise OSError("fixture disk unavailable")
    monkeypatch.setattr(TypedRawArtifactStorage,"_atomic_write",failed)
    core=FixtureCore("fixture-run:disk-failure")
    loop=RuntimeLoop.__new__(RuntimeLoop);loop.core=core
    loop.broker=SimpleNamespace(adapters={"run_command":adapter},budget_core=core)
    loop.artifacts=ArtifactStore(root=tmp_path/"artifacts")
    loop._settle_to_core(dispatch,invocation_id="fixture-run:disk-failure",epoch=1,
        log=SimpleNamespace(append=lambda **values:None),wall_time=0)
    assert loop._capture_output(dispatch,invocation_id="fixture-run:disk-failure")==()
    assert core.registered=={}


@pytest.mark.parametrize("offset,limit,expected",[(0,2,"allow"),(1,3,"allow"),(2,3,"denied"),(1,2,"denied")])
def test_utf8_original_byte_boundaries_are_enforced_by_core(tmp_path,monkeypatch,offset,limit,expected):
    from test_wp02_public_readback import build_peer,source,authorize,PUBLIC_ARTIFACT
    peer,bound,artifacts=build_peer(tmp_path)
    try:
        source(peer,bound,artifacts,text="a中b")
        ack,_=authorize(peer,bound,dict(artifact_id=PUBLIC_ARTIFACT,offset=offset,limit=limit))
        assert ack["outcome"]==expected
        if expected=="allow":
            from zonghe_runtime.runtime.artifact_readback import ArtifactReadbackAdapter
            args=ToolCallArgs(args=dict(artifact_id=PUBLIC_ARTIFACT,offset=offset,limit=limit))
            page=json.loads(ArtifactReadbackAdapter(ArtifactStore(root=artifacts)).invoke(
                ToolInvocation("utf8-page","read_artifact",args.digest,args.args)).payload)
            assert page["content"]==("a" if offset==0 else "中")
            assert page["next_offset"]==(1 if offset==0 else 4)
    finally:
        peer.close()
