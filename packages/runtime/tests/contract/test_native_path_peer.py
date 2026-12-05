"""Offline disposable 0.5 peer; no live provider or existing credentials/profile."""
import json,os,subprocess,sys
from pathlib import Path
import pytest
from test_upg2_native_model_v2 import Transport,reply
from zonghe_runtime.runtime.session import RuntimeSession
from zonghe_runtime.runtime.native_model import NativeModelAdapter
from zonghe_runtime.runtime.providers import ProviderSpec,RateLimitProfile
from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
from zonghe_runtime.runtime.native_paths import NativeReadFileAdapter,NativeWriteAdapter

RUNTIME=Path(__file__).resolve().parents[2];CORE=RUNTIME.parent/"core"


def test_real_native_peer_projection_read_proof_and_edit_scope_are_separate(tmp_path,monkeypatch):
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    workspace=tmp_path/"workspace";workspace.mkdir()
    (workspace/"checks.py").write_text("synthetic proof",encoding="utf-8")
    (workspace/"answer.txt").write_text("old answer",encoding="utf-8")
    # The host submits a draft; the Core owns admission and the resulting path projection.
    draft = dict(
        draft_id="native-path-fixture",
        schema_version=3,
        repo_root=str(workspace),
        user_intent="edit answer only",
        request=dict(value="edit answer only", origin="user"),
        allowed_paths=[dict(value="answer.txt", origin="user")],
        success_conditions=[
            dict(
                value=dict(
                    criterion_id="C",
                    description="review proof and answer",
                    evidence_method="human_review",
                    evidence_paths=["checks.py", "answer.txt"],
                ),
                origin="trusted_template",
            )
        ],
    )
    environment={key:os.environ[key] for key in ("SystemRoot","WINDIR","TEMP","TMP") if key in os.environ}
    environment["PYTHONPATH"]=str(CORE/"src")
    identity=json.loads(subprocess.check_output([sys.executable,"-B","-m","veritas.zr_abi_v05","--workspace-identity",str(workspace)],env=environment))
    host=dict(task_id="path-task",workspace_id=identity["workspace_id"],draft=draft,workspace_registry_path=str(tmp_path/"registry.sqlite3"),
        entry_qualification="offline_disposable_v05",runtime_source_root=None,holder="path-fixture",lease_expires_at="2999-01-01T00:00:00Z",
        budget=dict(requests=10,tool_calls=10,tokens=100000,output_bytes=1000000,wall_seconds=1000),capabilities=["read","write"],tool_effects={"read_file":"PURE_READ","apply_patch":"RECONCILABLE_WRITE"})
    host_path=tmp_path/"host.json";host_path.write_text(json.dumps(host),encoding="utf-8")
    profile=tmp_path/"synthetic-permission.json";profile.write_text(json.dumps(dict(policy_version="v2",rules=[dict(capabilities=["read"],authorization="allow"),dict(capabilities=["write"],authorization="allow")])),encoding="utf-8")
    transport=Transport([reply("chat_completions",calls=(("read_file",{"path":"checks.py"}),("apply_patch",{"op":"replace","path":"answer.txt","content":"new answer"})),),reply("chat_completions",text="proof visible")])
    model=NativeModelAdapter(ProviderSpec(provider_id="offline",model="fixture",base_url="https://example.invalid/v1",api_key_env="UNUSED",rate_limit=RateLimitProfile(max_retries=0)),transport=transport,credential_resolver=lambda _:"")
    session=RuntimeSession(core_root=CORE,runtime_root=RUNTIME,workspace=workspace,meta_root=tmp_path/"core",run_home=tmp_path/"runtime",native_host_config=host_path,
        model=model,model_request_bounds=ResourceBounds(requests=1,tool_calls=0,tokens=50,output_bytes=8192,wall_seconds=30),
        tool_call_bounds=ResourceBounds(requests=0,tool_calls=1,tokens=0,output_bytes=65536,wall_seconds=30),permission_profile=profile,use_workspace_catalogue=True)
    try:
        session.open(spec_ref="path-task",idempotency_key="native")
        assert isinstance(session.broker.adapters["read_file"],NativeReadFileAdapter)
        assert isinstance(session.broker.adapters["apply_patch"],NativeWriteAdapter)
        policy=session._current_native_path_policy()
        assert policy.check("checks.py")==workspace/"checks.py"
        assert policy.check("answer.txt",write=True)==workspace/"answer.txt"
        from zonghe_runtime.runtime.native_paths import NativePathRefused
        with pytest.raises(NativePathRefused,match="WRITE_SCOPE"):policy.check("checks.py",write=True)
        result=session.execute_loop()
        assert result.outcome.value=="RESPONSE_ENDED" and result.public_text=="proof visible"
        assert result.core_decision is None and len(transport.requests)==2
        assert session.core.budget_view()["occupied"]["tool_calls"]==2
        assert (workspace/"answer.txt").read_text()=="new answer"
        assert (workspace/"checks.py").read_text()=="synthetic proof"
    finally:session.close()
