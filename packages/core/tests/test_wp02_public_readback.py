"""WP02 Core in-process fixtures; no Runtime package dependency.

The bytes/metadata below are synthetic Core contract inputs, as in Core's
native MCP fixtures. Real Runtime writers and the full producer-to-model path
are tested separately by Runtime's controlled-readback consumer suite.
"""
import hashlib
import json
import subprocess
import sys
from datetime import timedelta
from pathlib import Path

import pytest

PUBLIC_ARTIFACT = "artifact:wp02-fixture:fixture-open:response:fixture-output"
PYTHON_EXECUTABLE = str(Path(sys.executable).resolve())


@pytest.fixture(autouse=True)
def no_external(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("WP02 Core fixture forbids processes/network")
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    import socket
    monkeypatch.setattr(socket, "create_connection", forbidden)


def build_peer(tmp_path, enabled=True, commands=True, check_mode=False):
    from veritas.authority import TaskAuthority
    from veritas.contracts import TaskSpec
    from veritas.owner_migration import workspace_identity
    from veritas.zr_abi_v05 import HostConfig, PeerV05
    assert "artifact_readback_enabled" in HostConfig.model_fields, "explicit default-off Core Host gate is required"
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    (artifacts / "raw").mkdir()
    criteria=[dict(criterion_id="H",description="fixture-only output review",evidence_method="human_review")]
    checks=[]
    if check_mode:
        (workspace/"checker.py").write_text("# fixture-only; never executed\n",encoding="utf-8")
        criteria=[dict(criterion_id="C",description="fixture check",evidence_method="run_tests",evidence_paths=["checker.py"])]
        checks=[dict(check_id="c",criterion_ids=["C"],argv=["python","checker.py"],cwd=".",timeout_s=10,expected_exit=0)]
    spec = TaskSpec(task_id="wp02-fixture", repo_root=str(workspace), request="fixture readback",
        allowed_paths=["."], success_conditions=criteria,verification_plan=checks)
    authority = TaskAuthority(task_id=spec.task_id, authority_revision=1, spec=spec,
        admission_id="wp02-fixture-admission", intent_digest="wp02-fixture-intent")
    host = dict(task_id=spec.task_id, workspace_id=workspace_identity(workspace)["workspace_id"],
        authority=authority.model_dump(mode="json"),
        budget=dict(requests=30, tool_calls=50, tokens=2000, output_bytes=200000, wall_seconds=1000),
        capabilities=["read","execute"], holder="wp02-fixture-owner",
        lease_expires_at="2999-01-01T00:00:00Z", approval_capability="a"*64,
        artifact_root=str(artifacts), entry_qualification="offline_disposable_v05",
        workspace_registry_path=str(tmp_path / "fixture-registry.sqlite3"),
        artifact_readback_enabled=enabled)
    profile=None
    if commands:
        from veritas.contracts import PermissionProfileV2, PermissionRule, Capability
        host["command_executables"]={"python":PYTHON_EXECUTABLE}
        host["capabilities"]=["read","command"]
        profile=PermissionProfileV2(rules=[PermissionRule(capabilities=[Capability("read"),Capability("command")],authorization="allow")])
    peer = PeerV05(meta_root=tmp_path / "fixture-core", host_config=host, profile=profile)
    opened = peer.dispatch("open_run", dict(task_id=spec.task_id,
        idempotency_key="fixture-open", holder=host["holder"], owner_epoch=1), 1)
    return peer, dict(run_id=opened["run_id"], holder=host["holder"], owner_epoch=1), artifacts


def call(peer, bound, operation, **values):
    return peer.dispatch(operation, dict(bound, **values), 1)


def _write_artifact_fixture(root, artifact_id, body, *, stream, raw, complete):
    """Write only synthetic protocol input; this does not test a production writer."""
    stem=hashlib.sha256(artifact_id.encode("utf-8")).hexdigest()
    storage=root/"raw" if raw else root
    storage.mkdir(parents=True,exist_ok=True)
    metadata=dict(version=1,artifact_id=artifact_id,stream=stream,size_bytes=len(body),
        sha256=hashlib.sha256(body).hexdigest(),readable=True)
    if raw:
        metadata.update(storage_kind="raw_bytes",capture_complete=complete)
        body_suffix,meta_suffix=".bin",".raw.meta.json"
    else:
        metadata.update(partial=not complete,total_bytes=len(body)+(0 if complete else 10),
                        missing_reason="",retention="task_local")
        body_suffix,meta_suffix=".txt",".meta.json"
    (storage/(stem+body_suffix)).write_bytes(body)
    (storage/(stem+meta_suffix)).write_text(json.dumps(metadata,sort_keys=True,ensure_ascii=False),
        encoding="utf-8")


def source_model(peer, bound, artifacts, text="HEAD 中间 TAIL", artifact_id=PUBLIC_ARTIFACT, partial=False, store=None):
    _write_artifact_fixture(artifacts,artifact_id,text.encode("utf-8"),
        stream="model_response",raw=False,complete=not partial)
    reserved = call(peer,bound,"reserve_budget", idempotency_key="model-"+hashlib.sha256(artifact_id.encode()).hexdigest(),
        action_class="model_request",
        bounds=dict(requests=1,tool_calls=0,tokens=20,output_bytes=65536,wall_seconds=20),
        expires_at="2999-01-01T00:00:00Z")
    call(peer,bound,"dispatch_started",reservation_id=reserved["reservation_id"])
    call(peer,bound,"settle_usage",reservation_id=reserved["reservation_id"],
        actual=dict(requests=1,tool_calls=0,tokens=2,output_bytes=len(text.encode()),wall_seconds=0),
        outcome_certainty="known",release=False)
    return call(peer,bound,"host_register_artifact", idempotency_key="source-"+hashlib.sha256(artifact_id.encode()).hexdigest(),
        artifact_id=artifact_id, reservation_id=reserved["reservation_id"], source_invocation_id="model:"+(artifact_id.split(":response:",1)[1] if ":response:" in artifact_id else hashlib.sha256(artifact_id.encode()).hexdigest()),
        source_kind="model", producer_kind="model_decoder", stream="model_response",
        capture_complete=not partial, host_capability="a"*64)


def source(peer,bound,artifacts,text="HEAD 中间 TAIL",artifact_id=PUBLIC_ARTIFACT,
           partial=False,store=None,tool="run_command",invocation=None,args=None,legacy_check=False):
    """Synthetic captured bytes; all source authorization/registration is actual Core."""
    invocation=invocation or bound["run_id"]+":source-"+hashlib.sha256(artifact_id.encode()).hexdigest()[:16]
    args=args or dict(argv=["python","-I"],cwd=".",timeout_s=1)
    ack,action=authorize(peer,bound,args,invocation,action=tool)
    assert ack["outcome"]=="prompt"
    call(peer,bound,"host_decide_approval",request_id=ack["approval_request_id"],decision="allow",
         host_capability="a"*64)  # Synthetic owner fixture only.
    ack=call(peer,bound,"resume_approval",request_id=ack["approval_request_id"],**action)
    assert ack["outcome"]=="allow"
    body=text.encode("utf-8")
    _write_artifact_fixture(artifacts,artifact_id,body,
        stream="stdout",raw=True,complete=not partial)
    ownership = "windows_job" if sys.platform == "win32" else "process_group"
    process=None if legacy_check else dict(owned_pid=4242,ownership_mechanism=ownership,
        execution_argv=[PYTHON_EXECUTABLE,"-I"],execution_cwd=peer.spec.repo_root)
    return call(peer,bound,"host_register_artifact",idempotency_key="raw-"+hashlib.sha256(artifact_id.encode()).hexdigest(),
        artifact_id=artifact_id,reservation_id=action["reservation_id"],source_invocation_id=invocation,
        source_kind="command",producer_kind="dispatcher_raw",stream="stdout",capture_complete=not partial,
        execution_exit_code=None if partial else 0,execution_status="OUTCOME_UNKNOWN" if partial else "SUCCEEDED",
        process_ref=process,host_capability="a"*64)


def authorize(peer,bound,args, invocation="page-1", *, action="read_artifact"):
    from veritas.settlement_seam import expected_binding_digest
    digest=hashlib.sha256(json.dumps(args,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()).hexdigest()[:32]
    reservation=call(peer,bound,"reserve_budget",idempotency_key=invocation,action_class="tool_call",
        bounds=dict(requests=0,tool_calls=1,tokens=0,output_bytes=65536,wall_seconds=10),
        expires_at="2999-01-01T00:00:00Z")
    payload=dict(invocation_id=invocation,action=action,actual_args=args,args_digest=digest,
        binding_digest=expected_binding_digest(action,digest),effect_class="PURE_READ" if action=="read_artifact" else "NON_IDEMPOTENT_COMMAND",
        reservation_id=reservation["reservation_id"])
    return call(peer,bound,"authorize_action",**payload),payload


def test_default_off_core_gate(tmp_path):
    peer,bound,artifacts=build_peer(tmp_path,False)
    try:
        source(peer,bound,artifacts)
        from veritas.durable_authority import AuthorityRefused
        with pytest.raises(AuthorityRefused,match="ARTIFACT_READBACK_DISABLED"):
            authorize(peer,bound,dict(artifact_id=PUBLIC_ARTIFACT,offset=0,limit=100))
    finally:
        peer.close()


def test_registered_source_page_and_settlement_use_current_core_binding(tmp_path):
    peer,bound,artifacts=build_peer(tmp_path)
    try:
        source(peer,bound,artifacts)
        ack,action=authorize(peer,bound,dict(artifact_id=PUBLIC_ARTIFACT,offset=0,limit=100))
        assert ack["outcome"] == "allow"
        admission=peer.acceptance.readback_admission(bound["run_id"],bound["holder"],1,action["actual_args"])
        fact=admission["artifact_read"]
        assert fact["source"]["capture_complete"] is True
        result=call(peer,bound,"settle_effect",invocation_id=action["invocation_id"],tool="read_artifact",
            effect_class="PURE_READ",args_digest=action["args_digest"],binding_digest=action["binding_digest"],
            outcome="SUCCEEDED",affected_paths=[],read_result=dict(capture_complete=True,
                output_bytes=fact["output_bytes"],output_digest=fact["output_digest"]))
        assert result["settlement_state"] == "SETTLED" and result["locators"] == []
    finally:
        peer.close()


@pytest.mark.parametrize("artifact_id",["missing","mcp-raw:private","preview-file:private","review-file:private"])
def test_unbound_or_private_source_is_not_authorized(tmp_path,artifact_id):
    peer,bound,artifacts=build_peer(tmp_path)
    try:
        ack,_=authorize(peer,bound,dict(artifact_id=artifact_id,offset=0,limit=100))
        assert ack["outcome"] == "denied" and ack["scope_refusal"]["released"] is True
    finally:
        peer.close()


def test_partial_source_is_readable_but_stays_partial(tmp_path):
    peer,bound,artifacts=build_peer(tmp_path)
    try:
        source(peer,bound,artifacts,partial=True)
        ack,action=authorize(peer,bound,dict(artifact_id=PUBLIC_ARTIFACT,offset=0,limit=100))
        assert ack["outcome"]=="allow"
        fact=peer.acceptance.readback_admission(bound["run_id"],bound["holder"],1,action["actual_args"])["artifact_read"]
        assert fact["source"]["capture_complete"] is False
    finally:
        peer.close()




def test_final_wire_bound_is_checked_before_authorization(tmp_path):
    peer,bound,artifacts=build_peer(tmp_path)
    try:
        identifier="artifact:"+bound["run_id"]+":response:"+"\\"*400
        source(peer,bound,artifacts,text="x"*1024,artifact_id=identifier)
        ack,_=authorize(peer,bound,dict(artifact_id=identifier,offset=0,limit=1024))
        assert ack["outcome"]=="denied", "a page must not claim full delivery then be clipped by the wire"
    finally:
        peer.close()


def test_tampered_source_and_cross_run_are_rejected(tmp_path):
    peer,bound,artifacts=build_peer(tmp_path)
    try:
        source(peer,bound,artifacts)
        other=peer.dispatch("open_run",dict(task_id=peer.spec.task_id,idempotency_key="second-run",holder=bound["holder"],owner_epoch=1),1)
        foreign=dict(bound,run_id=other["run_id"])
        ack,_=authorize(peer,foreign,dict(artifact_id=PUBLIC_ARTIFACT,offset=0,limit=100),"foreign-page")
        assert ack["outcome"]=="denied"
        (artifacts/"raw"/(hashlib.sha256(PUBLIC_ARTIFACT.encode()).hexdigest()+".bin")).write_bytes(b"tampered")
        ack,_=authorize(peer,bound,dict(artifact_id=PUBLIC_ARTIFACT,offset=0,limit=100),"tamper-page")
        assert ack["outcome"]=="denied"
    finally:
        peer.close()


def test_wrong_page_report_is_not_settled(tmp_path):
    from veritas.durable_authority import AuthorityRefused
    peer,bound,artifacts=build_peer(tmp_path)
    try:
        source(peer,bound,artifacts)
        ack,action=authorize(peer,bound,dict(artifact_id=PUBLIC_ARTIFACT,offset=0,limit=100))
        assert ack["outcome"]=="allow"
        with pytest.raises(AuthorityRefused,match="ARTIFACT_READ_REPORT_MISMATCH"):
            call(peer,bound,"settle_effect",invocation_id=action["invocation_id"],tool="read_artifact",
                effect_class="PURE_READ",args_digest=action["args_digest"],binding_digest=action["binding_digest"],
                outcome="SUCCEEDED",affected_paths=[],read_result=dict(capture_complete=True,output_bytes=1,output_digest="0"*64))
    finally:
        peer.close()


def test_expired_then_rotated_owner_cannot_reuse_source_binding(tmp_path):
    from datetime import datetime, timezone
    from veritas.durable_authority import AuthorityRefused
    peer,bound,artifacts=build_peer(tmp_path)
    try:
        source(peer,bound,artifacts)
        peer.store.clock=lambda: datetime(2999,1,2,tzinfo=timezone.utc)
        with pytest.raises(AuthorityRefused):
            peer.acceptance.readback_admission(bound["run_id"],bound["holder"],1,
                dict(artifact_id=PUBLIC_ARTIFACT,offset=0,limit=100))
        with pytest.raises(AuthorityRefused,match="SECOND_ACTOR_REFUSED"):
            peer.store.acquire_owner(peer.spec.task_id,"wp02-fixture-successor",
                expires_at="3000-01-01T00:00:00Z")
        owner=peer.store.acquire_owner(peer.spec.task_id,bound["holder"],
            expires_at="3000-01-01T00:00:00Z")
        assert owner["epoch"]==2
        with pytest.raises(AuthorityRefused,match="ARTIFACT_NOT_REGISTERED"):
            peer.acceptance.readback_admission(bound["run_id"],bound["holder"],2,
                dict(artifact_id=PUBLIC_ARTIFACT,offset=0,limit=100))
        with pytest.raises(AuthorityRefused):
            peer.acceptance.readback_admission(bound["run_id"],bound["holder"],1,
                dict(artifact_id=PUBLIC_ARTIFACT,offset=0,limit=100))
    finally:
        peer.close()


def test_registered_but_nonpublic_model_artifact_is_not_readable(tmp_path):
    peer,bound,artifacts=build_peer(tmp_path)
    try:
        source_model(peer,bound,artifacts,artifact_id="hidden-input")
        ack,_=authorize(peer,bound,dict(artifact_id="hidden-input",offset=0,limit=100))
        assert ack["outcome"]=="denied"
    finally:
        peer.close()


def test_model_source_is_not_a_public_command_output(tmp_path):
    peer,bound,artifacts=build_peer(tmp_path)
    try:
        source_model(peer,bound,artifacts)
        ack,_=authorize(peer,bound,dict(artifact_id=PUBLIC_ARTIFACT,offset=0,limit=100))
        assert ack["outcome"]=="denied", "a registered model/summary source is not a Core public-output receipt"
    finally:
        peer.close()


def test_internal_bound_checker_output_is_not_public(tmp_path):
    peer,bound,artifacts=build_peer(tmp_path,check_mode=True)
    try:
        demand=call(peer,bound,"request_verification",idempotency_key="checker-demand")["demands"][0]
        source(peer,bound,artifacts,text="PRIVATE CHECKER OUTPUT",artifact_id="checker-output",
            tool="run_tests",invocation=demand["invocation_id"],args=demand["actual_args"],legacy_check=True)
        ack,_=authorize(peer,bound,dict(artifact_id="checker-output",offset=0,limit=100),"checker-read")
        assert ack["outcome"]=="denied", "Core verification demand output is not a model tool result"
    finally:
        peer.close()
