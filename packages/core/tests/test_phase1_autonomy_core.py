import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from pydantic import ValidationError

from veritas.authority import TaskDraft
from veritas.durable_authority import AuthorityRefused
from veritas.owner_migration import workspace_identity
from veritas.zr_abi_v05 import HostConfig, PeerV05, SCHEMA_DIGEST


def host_fields():
    return dict(
        task_id="task", workspace_id="workspace", holder="owner",
        lease_expires_at="2099-01-01T00:00:00Z", capabilities=["read"],
        budget=dict(requests=2, tool_calls=3, tokens=1000, output_bytes=1000, wall_seconds=60),
    )


def policy(mode="plan", contract="brief_v1", *, writes=(), checks=None):
    return dict(version=1, mode=mode, allowed_write_paths=list(writes),
                acceptance_contract=contract, check_input_paths=checks or {}, max_turns=2)


def test_host_only_autonomy_preserves_wire_schema():
    legacy = HostConfig.model_validate(host_fields())
    explicit = HostConfig.model_validate(dict(host_fields(), autonomy=policy()))
    assert legacy.autonomy is None
    assert "autonomy" not in legacy.model_dump()
    assert HostConfig.model_validate(legacy.model_dump()).autonomy is None
    assert explicit.autonomy.model_dump() == policy()
    assert SCHEMA_DIGEST == "b047d21f147ac00132e2b8b42a97b5d236ca95c45649626d6063aa6fb6f42756"


@pytest.mark.parametrize("autonomy", [
    None, dict(policy(), version=True), dict(policy(), max_turns=True),
    dict(policy(), allowed_write_paths=["."]), dict(policy(), mode="all"),
    policy("plan", "artifact_only_v1", writes=["input.txt"]),
    policy("auto_edit", "brief_v1", writes=["input.txt"]),
    policy("auto_edit", "declared_checks_v1", writes=["input.txt"]),
    policy("auto_edit", "artifact_only_v1", writes=["../input.txt"]),
    policy("auto_edit", "artifact_only_v1", writes=["a.txt", "A.TXT"]),
])
def test_invalid_autonomy_fails_closed(autonomy):
    with pytest.raises(ValidationError):
        HostConfig.model_validate(dict(host_fields(), autonomy=autonomy))


def sha(body):
    return hashlib.sha256(body).hexdigest()


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()


def field(value):
    return {"value":value,"origin":"user","source_text":"explicit fixture"}


@pytest.fixture
def authority(tmp_path, monkeypatch):
    work = tmp_path/"workspace"
    work.mkdir()
    (work/"edit.txt").write_bytes(b"old")
    (work/"keep.txt").write_bytes(b"untouched")
    (work/"test_checker.py").write_bytes(b"def test_checker():\n    assert True\n")
    artifacts = tmp_path/"artifacts"
    (artifacts/"raw").mkdir(parents=True)
    (artifacts/"isolation-private").mkdir()
    host = dict(host_fields(),workspace_id=workspace_identity(work)["workspace_id"],
                artifact_root=str(artifacts),workspace_registry_path=str(tmp_path/"registry.sqlite"),
                entry_qualification="offline_disposable_v05",capabilities=["read","write","command","network"],
                approval_capability="a"*64)
    host["budget"].update(tool_calls=10,output_bytes=10000,wall_seconds=300)

    def admit(mode, contract, *, isolated=False, argv=None):
        chosen = dict(host)
        criteria = [field(dict(criterion_id="H",description="review",evidence_method="human_review"))]
        plans = []
        recipes = {}
        if isolated:
            monkeypatch.setattr("veritas.native_isolation._appcontainer_api_available",lambda: True)
            interpreter=tmp_path/"supply"/"python.exe"
            package=interpreter.parent/"Lib"/"site-packages"/"pytest"/"__init__.py"
            package.parent.mkdir(parents=True,exist_ok=True)
            interpreter.write_bytes(b"fixture only; never executed")
            package.write_bytes(b"fixture only; never imported")
            registered=tmp_path/"pytest.exe"
            registered.write_bytes(b"registry fixture")
            (tmp_path/"staging"/"runs").mkdir(parents=True,exist_ok=True)
            chosen.update(command_executables={"pytest":str(registered)},isolated_check=dict(
                version=1,interpreter_path=str(interpreter),interpreter_sha256=sha(interpreter.read_bytes()),
                staging_root=str(tmp_path/"staging"),writable_subdir="results",max_timeout_s=60))
            chosen["autonomy_supply_manifest"]={p.relative_to(interpreter.parent).as_posix():sha(p.read_bytes())
                for p in (interpreter,package)}
            plans=[field(dict(check_id="C",criterion_ids=["C"],argv=argv or ["pytest","-q","test_checker.py"],
                              cwd=".",timeout_s=5,expected_exit=0))]
            criteria=[field(dict(criterion_id="C",description="check exits zero",evidence_method="run_tests",
                                 evidence_paths=["edit.txt","test_checker.py"]))]
            recipes={"C":dict(recipe_id="pytest_g03_v1",input_paths=["edit.txt","test_checker.py"],
                              oracle_paths=["test_checker.py"])}
        chosen["autonomy"]=policy(mode,contract,writes=[] if mode=="plan" else ["edit.txt"],checks=recipes)
        chosen["draft"]=dict(draft_id="task",schema_version=5,user_intent="workspace contract fixtures",
                             request=field("workspace contract fixtures"),repo_root=str(work),
                             allowed_paths=[field("edit.txt"),field("keep.txt")],
                             success_conditions=criteria,verification_plan=plans)
        return chosen

    return work,artifacts,admit


class CoreRun:
    def __init__(self, authority, host):
        self.work,self.artifacts,_=authority
        self.config=host
        self.peer=PeerV05(meta_root=self.work.parent/"core",host_config=host)
        run=self.peer.dispatch("open_run",dict(task_id="task",holder="owner",owner_epoch=1,idempotency_key="run"),1)
        self.binding=dict(run_id=run["run_id"],holder="owner",owner_epoch=1)

    def __enter__(self):
        return self

    def __exit__(self,*_):
        self.peer.close()

    def call(self,method,**body):
        return self.peer.dispatch(method,dict(self.binding,**body),1)

    def reserve(self,key):
        return self.call("reserve_budget",idempotency_key=key,action_class="tool_call",
                         bounds=dict(requests=0,tool_calls=1,tokens=0,output_bytes=1000,wall_seconds=60),
                         expires_at="2099-01-01T00:00:00Z")["reservation_id"]

    def authorize(self,invocation,tool,args,effect_class):
        args_digest=sha(canonical(args))[:32]
        action=dict(invocation_id=invocation,action=tool,actual_args=args,args_digest=args_digest,
                    binding_digest=sha((tool+"|"+args_digest).encode())[:32],effect_class=effect_class,
                    reservation_id=self.reserve(invocation))
        return action,self.call("authorize_action",**action)

    def settle(self,action,paths):
        return self.call("settle_effect",invocation_id=action["invocation_id"],tool=action["action"],
                         args_digest=action["args_digest"],binding_digest=action["binding_digest"],
                         effect_class=action["effect_class"],outcome="SUCCEEDED",affected_paths=paths)

    def settle_usage(self,action):
        return self.call("settle_usage",reservation_id=action["reservation_id"],outcome_certainty="known",
                         actual=dict(requests=0,tool_calls=1,tokens=0,output_bytes=0,wall_seconds=0))

    def edit(self,content,invocation="edit"):
        action,decision=self.authorize(invocation,"apply_patch",dict(op="replace",path="edit.txt",content=content),
                                       "RECONCILABLE_WRITE")
        assert decision["outcome"]=="allow"
        (self.work/"edit.txt").write_bytes(content.encode())
        assert self.settle(action,["edit.txt"])["outcome"]=="applied"
        self.settle_usage(action)

    def green(self,key="verify"):
        demand=self.call("request_verification",idempotency_key=key)["demands"][0]
        action,permission=self.authorize(demand["invocation_id"],"run_tests",demand["actual_args"],"NON_IDEMPOTENT_COMMAND")
        assert permission["outcome"]=="allow"
        assert permission["approval_request_id"] is None
        with pytest.raises(AuthorityRefused,match="ISOLATION_NAMED_COMPLETION_REQUIRED"):
            self.settle(action,[])
        isolation=self.config["isolated_check"]
        path=self.work.parent/"staging"/"runs"/"g03-staging-0123456789"
        path.mkdir(parents=True)
        for record in demand["snapshot"]:
            (path/record["path"]).write_bytes((self.work/record["path"]).read_bytes())
        isolated_argv=[isolation["interpreter_path"],"-I","-B","-m", "pytest",*demand["check"]["argv"][1:]]
        request=dict(idempotency_key=key,host_capability="a"*64,execution_argv=isolated_argv,
                     execution_cwd=str(path),policy_digest=sha(canonical(isolation)),
                     **{k:isolation[k] for k in ("interpreter_path","interpreter_sha256")},
                     **{k:action[k] for k in ("invocation_id","reservation_id")},
                     demand_id=demand["demand_id"],check_id="C")
        permit=self.call("host_admit_isolated_check",**request)
        with pytest.raises(AuthorityRefused,match="ISOLATION_LAUNCH_ALREADY_CLAIMED"):
            self.call("host_admit_isolated_check",**request)
        process=dict(owned_pid=123,ownership_mechanism="windows_job",
                     execution_argv=isolated_argv,execution_cwd=str(path))
        ids={}
        for stream,body in (("stdout",b"1 passed\n"),("stderr",b"")):
            ident=key+":"+stream
            ids[stream+"_artifact_id"]=ident
            raw=self.artifacts/"raw"/sha(ident.encode())
            raw.with_suffix(".bin").write_bytes(body)
            raw.with_suffix(".raw.meta.json").write_bytes(canonical(dict(
                version=1,storage_kind="raw_bytes",artifact_id=ident,stream=stream,size_bytes=len(body),
                sha256=sha(body),capture_complete=True,readable=True)))
            registration=dict(idempotency_key=ident,artifact_id=ident,reservation_id=action["reservation_id"],
                source_invocation_id=action["invocation_id"],source_kind="command",producer_kind="dispatcher_raw",
                stream=stream,capture_complete=True,execution_exit_code=0,execution_status="SUCCEEDED",
                process_ref=process,host_capability="a"*64)
            with pytest.raises(AuthorityRefused,match="ISOLATION_ADMISSION_REQUIRED"):
                self.call("host_register_artifact",**registration)
            self.call("host_register_artifact",**registration,isolation_admission_id=permit["admission_id"])
        result=dict(idempotency_key=key,**{k:action[k] for k in (
                    "invocation_id","reservation_id","args_digest","binding_digest","actual_args")},
                    isolation_admission_id=permit["admission_id"],**ids,process_ref=process,exit_code=0,
                    status="SUCCEEDED",capture_complete=True,stop_reason="normal_exit",reclaimed=True,
                    host_capability="a"*64)
        with pytest.raises(AuthorityRefused,match="ISOLATION_COMPLETION_RECEIPT_REQUIRED"):
            self.call("host_submit_process_result",**result)
        receipt=dict(admission_id=permit["admission_id"],pid=process["owned_pid"],appcontainer=True,
                     ownership_mechanism="windows_job",reclaimed=True,survivors=0,
                     exit_code=0,execution_argv=isolated_argv,execution_cwd=str(path),
                     policy_digest=permit["policy_digest"],
                     completed_at=datetime.now(timezone.utc).isoformat().replace("+00:00","Z"))
        (self.artifacts/"isolation-private"/(permit["admission_id"]+".json")).write_bytes(canonical(receipt))
        assert self.call("host_submit_process_result",**result)["state"]=="KNOWN"
        with pytest.raises(AuthorityRefused,match="AUTONOMY_CHECK_COMPLETION_REQUIRED"):
            self.settle_usage(action)
        evidence=dict(idempotency_key=key,demand_id=demand["demand_id"],**ids,
                      **{k:result[k] for k in ("invocation_id","reservation_id","isolation_admission_id",
                                              "exit_code","status","capture_complete")})
        checked=self.call("submit_checked_evidence",**evidence)
        assert checked["satisfied"]
        self.settle_usage(action)
        return evidence,checked


def test_plan_refuses_write_before_dispatch(authority):
    with CoreRun(authority,authority[2]("plan","brief_v1")) as run:
        _,read=run.authorize("read","read_file",{"path":"edit.txt"},"PURE_READ")
        assert read["outcome"]=="allow"
        _,write=run.authorize("write","apply_patch",dict(op="replace",path="edit.txt",content="wrong"),"RECONCILABLE_WRITE")
        assert write["outcome"]=="denied"
        assert write["scope_refusal"]["released"]
        with pytest.raises(AuthorityRefused,match="AUTONOMY_OPERATION_REFUSED"):
            run.call("request_verification",idempotency_key="v")
        assert (run.work/"edit.txt").read_bytes()==b"old"


def test_auto_edit_is_bounded_by_write_grant_and_stays_unverified_without_check(authority):
    with CoreRun(authority,authority[2]("auto_edit","artifact_only_v1")) as run:
        _,other=run.authorize("other","apply_patch",dict(op="replace",path="keep.txt",content="wrong"),"RECONCILABLE_WRITE")
        assert other["scope_refusal"]["code"]=="AUTONOMY_SCOPE_REFUSED"
        run.edit("new")
        finish=run.call("acceptance_status")
        assert finish["verdict"]=="MORE_EVIDENCE_REQUIRED"
        assert "verification:artifact-only" in finish["residual_deficit"]
        assert "no-op" not in finish["residual_deficit"]


def test_full_auto_missing_g03_and_unregistered_pytest_shape_fail_at_admission(authority):
    work,_,admit=authority
    with pytest.raises(AuthorityRefused,match="AUTONOMY_G03_UNAVAILABLE"):
        PeerV05(meta_root=work.parent/"core",host_config=admit("full_auto","artifact_only_v1"))
    with pytest.raises(AuthorityRefused,match="AUTONOMY_CHECK_RECIPE_REFUSED"):
        PeerV05(meta_root=work.parent/"core",host_config=admit(
            "auto_edit","declared_checks_v1",isolated=True,argv=["pytest","--plugins","test_checker.py"]))


@pytest.mark.parametrize("contract",["declared_checks_v1","strict_v1"])
def test_isolated_named_check_records_green_evidence_but_only_declared_contract_auto_accepts(authority,contract):
    with CoreRun(authority,authority[2]("auto_edit",contract,isolated=True)) as run:
        run.edit("new")
        _,nondemand=run.authorize("model-proposed","run_tests",
            dict(commands=[["pytest","-q","test_checker.py"]],cwd=".",timeout_s=5),"NON_IDEMPOTENT_COMMAND")
        assert nondemand["scope_refusal"]["code"]=="AUTONOMY_CHECK_DEMAND_REQUIRED"
        evidence,checked=run.green()
        before=run.call("acceptance_status")
        now=run.peer.store.clock()
        run.peer.store.clock=lambda:now+timedelta(seconds=400)
        assert run.call("submit_checked_evidence",**evidence)==checked
        if contract=="declared_checks_v1":
            assert run.call("acceptance_status")==before
            assert before["verdict"]=="PASS"
        else:
            assert before["verdict"]=="MORE_EVIDENCE_REQUIRED"
            assert "semantic-proof:C" in before["residual_deficit"]
            assert "check:C" in run.call("acceptance_status")["residual_deficit"]
        (run.work/"edit.txt").write_bytes(b"external change")
        with pytest.raises(AuthorityRefused,match="CORE_MUTATION_CURRENT_CHANGED"):
            run.call("acceptance_status")


def test_net_unchanged_can_never_mechanically_pass_an_edit(authority):
    with CoreRun(authority,authority[2]("auto_edit","declared_checks_v1",isolated=True)) as run:
        run.edit("new")
        run.edit("old","restore-original")
        run.green()
        result=run.call("acceptance_status")
        assert result["verdict"]=="MORE_EVIDENCE_REQUIRED"
        assert "no-op" in result["residual_deficit"]


def test_preclaim_abort_is_known_no_dispatch_and_replay_safe(authority):
    with CoreRun(authority,authority[2]("auto_edit","declared_checks_v1",isolated=True)) as run:
        demand=run.call("request_verification",idempotency_key="v")["demands"][0]
        action,decision=run.authorize(demand["invocation_id"],"run_tests",demand["actual_args"],"NON_IDEMPOTENT_COMMAND")
        assert decision["outcome"]=="allow"
        request=dict(reservation_id=action["reservation_id"],outcome_certainty="known",release=True,actual=None)
        settle=run.call("settle_usage",**request)
        assert settle["released"] and set(settle["actual"].values())=={0}
        assert run.call("settle_usage",**request)==settle


def test_autonomy_interpreter_identity_never_requires_an_unbounded_read(authority,monkeypatch):
    host=authority[2]("auto_edit","declared_checks_v1",isolated=True)
    interpreter=Path(host["isolated_check"]["interpreter_path"])
    read_bytes=Path.read_bytes

    def guarded_read(path):
        assert path!=interpreter, "dedicated interpreter must use bounded streaming"
        return read_bytes(path)

    with CoreRun(authority,host) as run:
        monkeypatch.setattr(Path,"read_bytes",guarded_read)
        assert run.peer.isolation._interpreter_sha256()==host["isolated_check"]["interpreter_sha256"]


def confirmed(host):
    draft_digest=TaskDraft.model_validate(host["draft"]).digest()
    host["draft_confirmation_required"]=True
    host["confirmation"]=dict(confirmation_id="operator-accepted",draft_digest=draft_digest,
                              confirmed_by="test-operator",confirmed_by_user=True)
    payload={key:host[key] for key in ("task_id","workspace_id","holder","autonomy","budget","capabilities")}
    payload.update(draft_digest=draft_digest,command_executables=host.get("command_executables",{}),
                   isolated_check=host.get("isolated_check"),autonomy_supply_manifest=host.get("autonomy_supply_manifest",{}))
    host["autonomy_confirmation_digest"]=sha(canonical(payload))


def test_core_confirmation_binds_policy_and_protected_paths_cannot_be_granted(authority):
    work,_,admit=authority
    host=admit("auto_edit","artifact_only_v1")
    host["draft"]["must_not_modify"]=[field("keep.txt")]
    confirmed(host)
    host["autonomy"]["allowed_write_paths"]=["keep.txt"]
    with pytest.raises(AuthorityRefused,match="AUTONOMY_CONFIRMATION_STALE"):
        PeerV05(meta_root=work.parent/"core",host_config=host)
    confirmed(host)
    with pytest.raises(AuthorityRefused,match="RESOURCE_SCOPE_REFUSED"):
        PeerV05(meta_root=work.parent/"core",host_config=host)


def test_plan_turn_limit_is_durable_and_cannot_be_reset_with_an_idempotent_open(authority):
    host=authority[2]("plan","brief_v1")
    host["autonomy"]["max_turns"]=1
    with CoreRun(authority,host) as run:
        kwargs=dict(action_class="model_request",
                    bounds=dict(requests=1,tool_calls=0,tokens=100,output_bytes=100,wall_seconds=10),
                    expires_at="2099-01-01T00:00:00Z")
        original=run.call("reserve_budget",idempotency_key="model1",**kwargs)
        assert run.call("reserve_budget",idempotency_key="model1",**kwargs)==original
        with pytest.raises(AuthorityRefused,match="AUTONOMY_TURN_LIMIT"):
            run.call("reserve_budget",idempotency_key="model2",**kwargs)
    with CoreRun(authority,host) as run:
        with pytest.raises(AuthorityRefused,match="AUTONOMY_TURN_LIMIT"):
            run.call("reserve_budget",idempotency_key="model2",**kwargs)
