"""G05 CLI settings use only disposable Host state; no GUI/provider/credential IO."""
import io
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from zonghe_runtime.desktop import local_channel
from zonghe_runtime.desktop.native_settings import NativeSettingsStore
from zonghe_runtime.desktop.service import DesktopService


@pytest.fixture(autouse=True)
def no_provider_credentials(monkeypatch):
    from zonghe_runtime.desktop.native_config import WindowsCredentialStore, NativeProviderService
    from zonghe_runtime.runtime.provider_transport import CancellableTransport
    def forbidden(*args, **kwargs):raise AssertionError("settings must not resolve credentials or contact provider")
    monkeypatch.setattr(WindowsCredentialStore, "resolve", forbidden)
    monkeypatch.setattr(NativeProviderService, "_credential", forbidden)
    for name in ("send", "send_split", "stream"):monkeypatch.setattr(CancellableTransport, name, forbidden)


def store(root, name="custom.json"):
    return NativeSettingsStore(root/name, root/"state", root/"core", root/"runtime")


def context_request(identity="context-test"):
    return dict(requestId=identity, method="settings.context", payload={})


def intent(root):
    workspace=root/"workspace";workspace.mkdir(exist_ok=True)
    return dict(provider=dict(provider_id="synthetic-local", name="Synthetic", model="synthetic-v2",
        protocol="chat_completions", base_url="http://127.0.0.1:9/v1", credential_mode="none"),
        workspace_allowlist=[str(workspace)])


@pytest.mark.parametrize("state", ["missing", "invalid", "dependency"])
def test_context_is_host_only_readonly_metadata_with_true_custom_paths(tmp_path, state):
    subject=store(tmp_path)
    if state=="invalid":subject.path.write_bytes(b"malformed-not-config")
    elif state=="dependency":
        proposal=intent(tmp_path);preview=subject.validate(proposal)
        subject.save(proposal, preview["currentRevision"], preview["scopeDigest"])
    original=subject.path.read_bytes() if subject.path.exists() else None
    with DesktopService(state_root=subject.state_root, settings_store=subject) as service:
        before=[list(service.db.execute("SELECT * FROM "+name)) for name in ("requests","events")]
        reply=service.handle(context_request())
        assert reply["ok"], reply
        assert reply["result"]==dict(schemaVersion=1, configPath=str(subject.path),
            stateRoot=str(subject.state_root), backupRoot=str(subject.backup_root))
        assert [list(service.db.execute("SELECT * FROM "+name)) for name in ("requests","events")]==before
    assert (subject.path.read_bytes() if subject.path.exists() else None)==original


def test_binding_refuses_replacement_host_even_with_same_revision(tmp_path):
    binder=getattr(local_channel,"bind_local_channel",None)
    assert callable(binder), "multi-request CLI needs the existing endpoint identity pinned"
    first=store(tmp_path,"first.json")
    with DesktopService(state_root=first.state_root,settings_store=first) as service:
        with local_channel.LocalChannelServer(service):
            bound=binder(first.state_root)
            assert bound.request(context_request())["result"]["configPath"]==str(first.path)
    second=store(tmp_path,"second.json")
    with DesktopService(state_root=second.state_root,settings_store=second) as service:
        with local_channel.LocalChannelServer(service):
            reply=bound.request(context_request("after-replacement"))
            assert not reply["ok"] and reply["error"]["code"]=="HOST_CONTEXT_CHANGED"
            assert service.db.execute("SELECT count(*) FROM requests").fetchone()[0]==0


@pytest.mark.parametrize("length", [4096,4097,20000])
def test_binding_endpoint_read_is_unbuffered_and_cumulatively_bounded(tmp_path, monkeypatch, length):
    binder=getattr(local_channel,"bind_local_channel",None)
    assert callable(binder), "bounded loader is required"
    raw=(b"x"*length);path=tmp_path/"local-endpoint.json";path.write_bytes(raw)
    original=Path.open;counts=[]
    def opened(self,*args,**kwargs):
        if self!=path:return original(self,*args,**kwargs)
        mode=args[0] if args else kwargs.get("mode","r")
        assert mode=="rb" and kwargs.get("buffering")==0
        stream=original(self,*args,**kwargs)
        class Counting:
            def __enter__(self):return self
            def __exit__(self,*exc):stream.close()
            def read(self,n):
                assert n>=0
                value=stream.read(n);counts.append(len(value));return value
        return Counting()
    monkeypatch.setattr(Path,"open",opened)
    with pytest.raises(ValueError):binder(tmp_path)
    assert sum(counts)==min(length,4097)


def test_binding_handles_deep_json_and_does_not_include_auth_in_repr(tmp_path):
    binder=getattr(local_channel,"bind_local_channel",None)
    assert callable(binder)
    (tmp_path/"local-endpoint.json").write_bytes(b"["*1100+b"0"+b"]"*1100)
    with pytest.raises(ValueError):binder(tmp_path)
    subject=store(tmp_path)
    with DesktopService(state_root=subject.state_root,settings_store=subject) as service:
        with local_channel.LocalChannelServer(service) as server:
            bound=binder(subject.state_root)
            if server._auth.hex() in repr(bound):raise AssertionError("private endpoint capability leaked in repr")
            if server._auth.hex() in json.dumps(bound.request(context_request())):
                raise AssertionError("private endpoint capability leaked in context")


def test_context_does_not_change_existing_settings_projection_shapes(tmp_path):
    subject=store(tmp_path);proposal=intent(tmp_path)
    read_keys={"schemaVersion","status","errorCode","editable","currentRevision","desiredRevision",
        "effectiveRevision","scopeDigest","scopePreview","restartRequired"}
    assert set(subject.read())==read_keys
    preview=subject.validate(proposal)
    assert set(preview)==read_keys-{"editable"}
    with DesktopService(state_root=subject.state_root,settings_store=subject) as service:
        assert service.handle(context_request())["ok"]
    assert set(subject.read())==read_keys
    assert subject.validate(proposal)==preview


class TTY(io.StringIO):
    def isatty(self):return True


def cli_module():
    import importlib.util, importlib
    name="zonghe_runtime.runtime.native_settings_cli"
    assert importlib.util.find_spec(name) is not None, "friendly settings controller is missing"
    return importlib.import_module(name)


def cli_args(root, action="configure", **changes):
    value=dict(state_root=root,settings_action=action,preview=False,repair_invalid=False,json=False,request_id=None)
    value.update(changes);return SimpleNamespace(**value)


def cold_lines(root, confirmation="保存"):
    workspace=root/"workspace";workspace.mkdir(exist_ok=True)
    # Six provider fields, workspace/read/write/live, three budgets, turns/output/timeout/window.
    return ["synthetic-local","Synthetic","synthetic-v2","chat_completions","http://127.0.0.1:9/v1","none",
        str(workspace),"yes","no","test","","","","","","","",confirmation]


def controller(module, subject, service, lines, monkeypatch, *, fault=None, **options):
    calls=[];reads=0
    class Bound:
        def request(self,request,**kwargs):
            nonlocal reads
            calls.append(request)
            if request["method"]=="settings.read":reads+=1
            reply=service.handle(request)
            if fault is not None:reply=fault(request,reply,reads)
            return reply
    monkeypatch.setattr(module,"bind_local_channel",lambda root:Bound())
    stdout,stderr=io.StringIO(),io.StringIO()
    code=module.run_settings(cli_args(subject.state_root,**options),stdin=TTY("\n".join(lines)+"\n"),stdout=stdout,stderr=stderr)
    return code,stdout.getvalue(),stderr.getvalue(),calls


@pytest.mark.parametrize("finish", ["cancel","", "EOF"])
def test_friendly_config_cancel_uses_host_preview_and_never_saves(tmp_path,monkeypatch,finish):
    module=cli_module();subject=store(tmp_path)
    lines=cold_lines(tmp_path,finish)
    if finish=="EOF":lines=lines[:-1]
    with DesktopService(state_root=subject.state_root,settings_store=subject) as service:
        code,out,err,calls=controller(module,subject,service,lines,monkeypatch)
        assert [item["method"] for item in calls]==["settings.context","settings.read","settings.validate"]
        assert not subject.path.exists() and not service.db.execute("SELECT * FROM requests").fetchall()
    assert "已保存" not in out and not err


def test_confirmed_save_uses_host_digest_and_does_not_hot_activate(tmp_path,monkeypatch):
    module=cli_module();subject=store(tmp_path)
    with DesktopService(state_root=subject.state_root,settings_store=subject) as service:
        code,out,err,calls=controller(module,subject,service,cold_lines(tmp_path),monkeypatch)
        assert code==0 and not err and "已保存" in out
        assert [item["method"] for item in calls]==["settings.context","settings.read","settings.validate","settings.save","settings.read"]
        save=calls[3];preview=subject.validate(calls[2]["payload"]["intent"])
        assert save["payload"]["expectedRevision"]=="missing"
        assert save["payload"]["confirmedScopeDigest"]!=preview["scopeDigest"]  # current changed after assignment
        assert service.db.execute("SELECT count(*) FROM requests").fetchone()[0]==1
        saved=subject.read();assert saved["effectiveRevision"] is None and saved["restartRequired"]
        assert saved["editable"]["model_request_bounds"]["tokens"]==4096
        assert saved["editable"]["task_budget"]["tokens"]==16384


@pytest.mark.parametrize("fault_name", ["refresh_timeout","refresh_changed","refresh_interrupt"])
def test_saved_known_is_not_lost_when_following_refresh_fails(tmp_path,monkeypatch,fault_name):
    module=cli_module();subject=store(tmp_path)
    def fault(request,reply,reads):
        if request["method"]=="settings.read" and reads==2:
            if fault_name=="refresh_interrupt":raise KeyboardInterrupt()
            return dict(requestId=request["requestId"],ok=False,error=dict(code="HOST_CONTEXT_CHANGED" if fault_name=="refresh_changed" else "HOST_REQUEST_TIMEOUT"))
        return reply
    with DesktopService(state_root=subject.state_root,settings_store=subject) as service:
        code,out,err,calls=controller(module,subject,service,cold_lines(tmp_path),monkeypatch,fault=fault)
        assert code==0 and "已保存" in out and "刷新" in out
        assert "UNKNOWN" not in out+err and sum(r["method"]=="settings.save" for r in calls)==1
        assert subject.read()["currentRevision"] in out


@pytest.mark.parametrize("fault_name", ["save_timeout","wrong_receipt","wrong_id","save_interrupt"])
def test_save_before_valid_receipt_is_unknown_and_never_replayed(tmp_path,monkeypatch,fault_name):
    module=cli_module();subject=store(tmp_path)
    def fault(request,reply,reads):
        if request["method"]=="settings.save":
            if fault_name=="save_interrupt":raise KeyboardInterrupt()
            if fault_name=="save_timeout":return dict(requestId=request["requestId"],ok=False,error=dict(code="HOST_REQUEST_TIMEOUT"))
            if fault_name=="wrong_id":return dict(reply,requestId="different")
            reply=json.loads(json.dumps(reply));reply["result"]["currentRevision"]="f"*64
        return reply
    with DesktopService(state_root=subject.state_root,settings_store=subject) as service:
        code,out,err,calls=controller(module,subject,service,cold_lines(tmp_path),monkeypatch,fault=fault)
        assert code==2 and "UNKNOWN" in out+err and "已保存" not in out
        assert sum(r["method"]=="settings.save" for r in calls)==1 and subject.path.exists()


def test_unchanged_sparse_edit_has_no_validate_or_save(tmp_path,monkeypatch):
    module=cli_module();subject=store(tmp_path);proposal=intent(tmp_path)
    preview=subject.validate(proposal);subject.save(proposal,preview["currentRevision"],preview["scopeDigest"])
    before=subject.path.read_bytes()
    with DesktopService(state_root=subject.state_root,settings_store=subject) as service:
        code,out,err,calls=controller(module,subject,service,[""]*17,monkeypatch)
    assert code==0 and "没有修改" in out and not err and subject.path.read_bytes()==before
    assert [r["method"] for r in calls]==["settings.context","settings.read"]


@pytest.mark.parametrize("root", [None,Path("relative-state")])
def test_new_settings_require_explicit_absolute_root_before_binding(monkeypatch,root):
    module=cli_module()
    def forbidden(*args,**kwargs):raise AssertionError("invalid root reached host")
    monkeypatch.setattr(module,"bind_local_channel",forbidden)
    out,err=io.StringIO(),io.StringIO()
    assert module.run_settings(cli_args(root,"show"),stdin=io.StringIO(),stdout=out,stderr=err)==2


def test_new_configure_requires_tty_and_preview_mode_never_saves(tmp_path,monkeypatch):
    module=cli_module();out,err=io.StringIO(),io.StringIO()
    def forbidden(*args,**kwargs):raise AssertionError("nonTTY configure reached host")
    monkeypatch.setattr(module,"bind_local_channel",forbidden)
    assert module.run_settings(cli_args(tmp_path),stdin=io.StringIO(),stdout=out,stderr=err)==2
    subject=store(tmp_path)
    with DesktopService(state_root=subject.state_root,settings_store=subject) as service:
        code,out,err,calls=controller(module,subject,service,cold_lines(tmp_path),monkeypatch,preview=True)
        assert code==0 and all(r["method"]!="settings.save" for r in calls) and not subject.path.exists()


def test_error_code_request_id_and_prompt_values_cannot_control_terminal(tmp_path,monkeypatch):
    module=cli_module();subject=store(tmp_path)
    bad="\x1b[2J\u202ePRIVATE_ERROR_SHOULD_NOT_ECHO"
    class Bad:
        def request(self,request,**kwargs):return dict(requestId=request["requestId"],ok=False,error=dict(code=bad,message=bad))
    monkeypatch.setattr(module,"bind_local_channel",lambda root:Bad())
    out,err=io.StringIO(),io.StringIO()
    assert module.run_settings(cli_args(subject.state_root,"show"),stdin=io.StringIO(),stdout=out,stderr=err)==2
    if "PRIVATE_ERROR_SHOULD_NOT_ECHO" in out.getvalue()+err.getvalue():raise AssertionError("untrusted error echoed")
    assert "\x1b" not in out.getvalue()+err.getvalue() and "\u202e" not in out.getvalue()+err.getvalue()


def test_native_cli_parser_routes_settings_without_default_state_or_generic_request(
    tmp_path, monkeypatch, capsys
):
    from zonghe_runtime.runtime import native_cli

    def forbidden(*args):
        raise AssertionError("settings flow reached the old default/generic path")

    monkeypatch.setattr(native_cli, "default_state_root", forbidden)
    monkeypatch.setattr(native_cli, "local_request", forbidden)
    subject = store(tmp_path)
    with DesktopService(state_root=subject.state_root, settings_store=subject) as service:
        with local_channel.LocalChannelServer(service):
            assert native_cli.main([
                "--state-root", str(subject.state_root), "settings", "show", "--json",
            ]) == 0

    shown = json.loads(capsys.readouterr().out)
    assert shown["context"] == subject.context()
    assert shown["status"] == subject.read()["status"]


# --- Real LocalChannel consumers (Task 3): no bind monkeypatch; real pipe+service+store. ---


class SentinelBackend:
    def __init__(self):self.calls=[]
    def handle(self,request):
        self.calls.append(request)
        raise AssertionError("settings flow must never dispatch the task backend")
    def close(self):self.calls.append("close")


def real_cli(root,action="configure",lines=None,**changes):
    out,err=io.StringIO(),io.StringIO()
    stdin=TTY("\n".join(lines)+"\n") if lines is not None else io.StringIO()
    code=cli_module().run_settings(cli_args(root,action,**changes),stdin=stdin,stdout=out,stderr=err)
    return code,out.getvalue(),err.getvalue()


def test_real_channel_cold_start_configure_save_and_reopen_reload(tmp_path):
    module=cli_module();subject=store(tmp_path);sentinel=SentinelBackend()
    with DesktopService(state_root=subject.state_root,backend=sentinel,settings_store=subject) as service:
        with local_channel.LocalChannelServer(service):
            assert len((subject.state_root/"local-endpoint.json").read_bytes())<=4096  # legal descriptor size
            code,out,err=real_cli(subject.state_root,lines=cold_lines(tmp_path))
            assert code==0 and "已保存" in out and not err,(out,err)
            assert sentinel.calls==[]  # save must not hot-dispatch the existing backend identity
            assert subject.read()["effectiveRevision"] is None and subject.read()["restartRequired"]
            assert service.db.execute("SELECT count(*) FROM requests WHERE state='SETTLED'"
                " AND request_json LIKE '%settings.save%'").fetchone()[0]==1
    assert sentinel.calls==["close"]  # only lifecycle close, no settings dispatch
    saved=subject.path.read_bytes()
    with DesktopService(state_root=subject.state_root,settings_store=store(tmp_path)) as service2:
        with local_channel.LocalChannelServer(service2):
            code,out,err=real_cli(subject.state_root,action="show",json=True)
            assert code==0 and not err,(out,err)
            shown=json.loads(out)
            assert shown["editable"]["provider"]["model"]=="synthetic-v2"
            assert shown["editable"]["provider"]["provider_id"]=="synthetic-local"
            assert shown["currentRevision"] not in (None,"missing")
            code,out,err=real_cli(subject.state_root,lines=[""]*17+["保存"])
            assert code==0 and "没有修改" in out and not err,(out,err)
    assert subject.path.read_bytes()==saved


def test_real_channel_save_request_id_conflict_and_settled_replay_idempotency(tmp_path):
    module=cli_module();subject=store(tmp_path)
    with DesktopService(state_root=subject.state_root,settings_store=subject) as service:
        with local_channel.LocalChannelServer(service):
            code,out,err=real_cli(subject.state_root,lines=cold_lines(tmp_path),request_id="settings-once")
            assert code==0 and "已保存" in out and not err,(out,err)
            first=subject.path.read_bytes()
            changed=cold_lines(tmp_path);changed[2]="synthetic-v3"
            code,out,err=real_cli(subject.state_root,lines=changed,request_id="settings-once")
            assert code==2 and "REQUEST_CONFLICT" in err and "UNKNOWN" not in out+err,(out,err)
            assert subject.path.read_bytes()==first
            assert service.db.execute("SELECT count(*) FROM requests").fetchone()[0]==1
            row=service.db.execute("SELECT request_json,response FROM requests WHERE id='settings-once'").fetchone()
            stored=json.loads(row[0])
            replay=local_channel.bind_local_channel(subject.state_root).request(
                {k:stored[k] for k in ("requestId","method","payload")})
            assert replay["ok"] and replay["result"]==json.loads(row[1])["result"]
            assert service.db.execute("SELECT count(*) FROM requests").fetchone()[0]==1


def test_real_channel_pending_save_reconciles_unknown_then_known(tmp_path,monkeypatch):
    module=cli_module();subject=store(tmp_path)
    def broken_save(*args,**kwargs):raise OSError("simulated crash after prepare")
    with DesktopService(state_root=subject.state_root,settings_store=subject) as service1:
        with local_channel.LocalChannelServer(service1):
            monkeypatch.setattr(subject,"save",broken_save)
            code,out,err=real_cli(subject.state_root,lines=cold_lines(tmp_path),request_id="crash-\x1b[31mid")
            assert code==2 and "SETTINGS_OUTCOME_UNKNOWN" in err,(out,err)
            assert "\x1b" not in out+err  # control-char requestId arrives JSON-escaped only
            assert service1.db.execute("SELECT state FROM requests").fetchone()[0]=="PENDING"
    subject2=store(tmp_path)
    with DesktopService(state_root=subject.state_root,settings_store=subject2) as service2:
        with local_channel.LocalChannelServer(service2):
            seen={}
            original=module._request
            def recording(bound,method,payload,request_id=None):
                seen[method]=payload
                return original(bound,method,payload,request_id)
            monkeypatch.setattr(module,"_request",recording)
            code,out,err=real_cli(subject.state_root,lines=cold_lines(tmp_path),request_id="crash-\x1b[31mid")
            assert code==2 and "SETTINGS_OUTCOME_UNKNOWN" in err,(out,err)
            assert "settings.save" in seen
            payload=seen["settings.save"]
            subject2.save(payload["intent"],payload["expectedRevision"],payload["confirmedScopeDigest"])
            request=dict(requestId="crash-\x1b[31mid",method="settings.save",payload=payload)
            reply=local_channel.bind_local_channel(subject.state_root).request(request)
            assert reply["ok"] and reply["result"]["recoveryState"]=="DESIRED_CURRENT"
            assert reply["result"]["currentRevision"] not in (None,"missing")


def test_real_channel_refuses_foreign_host_before_settings_calls(tmp_path):
    module=cli_module()
    subject_a,subject_b=store(tmp_path/"a"),store(tmp_path/"b")
    subject_a.state_root.mkdir(parents=True,exist_ok=True)
    with DesktopService(state_root=subject_b.state_root,settings_store=subject_b) as service_b:
        with local_channel.LocalChannelServer(service_b):
            endpoint=(subject_b.state_root/"local-endpoint.json").read_bytes()
            (subject_a.state_root/"local-endpoint.json").write_bytes(endpoint)
            code,out,err=real_cli(subject_a.state_root,action="show",json=True)
            assert code==2 and "SETTINGS_CONTEXT_INVALID" in err,(out,err)
            assert service_b.db.execute("SELECT count(*) FROM requests").fetchone()[0]==0
            assert not subject_b.path.exists()


def test_real_channel_endpoint_growing_past_bound_is_refused_before_any_host_call(tmp_path):
    module=cli_module();subject=store(tmp_path)
    with DesktopService(state_root=subject.state_root,settings_store=subject) as service:
        with local_channel.LocalChannelServer(service):
            endpoint=(subject.state_root/"local-endpoint.json").read_bytes()
            (subject.state_root/"local-endpoint.json").write_bytes(endpoint+b" "*4096)
            code,out,err=real_cli(subject.state_root,action="show",json=True)
            assert code==2 and "SETTINGS_HOST_ERROR" in err,(out,err)


def test_real_channel_context_window_reset_preserved_and_backup(tmp_path):
    module=cli_module();subject=store(tmp_path)
    lines=cold_lines(tmp_path);lines[16]="8192"
    with DesktopService(state_root=subject.state_root,settings_store=subject) as service:
        with local_channel.LocalChannelServer(service):
            code,out,err=real_cli(subject.state_root,lines=lines)
            assert code==0 and "已保存" in out and not err,(out,err)
            assert subject.read()["editable"]["provider"]["context_window_tokens"]==8192
            saved_once=subject.path.read_bytes()
            code,out,err=real_cli(subject.state_root,lines=[""]*17+["保存"])
            assert code==0 and "没有修改" in out and not err,(out,err)
            assert subject.path.read_bytes()==saved_once  # blank window never re-declares
            code,out,err=real_cli(subject.state_root,lines=[""]*16+["unknown","保存"])
            assert code==0 and "已保存" in out and not err,(out,err)
            assert subject.read()["editable"]["provider"]["context_window_tokens"] is None
    backups=list(subject.backup_root.glob("*.json"))
    assert len(backups)==1 and backups[0].read_bytes()==saved_once


def test_real_channel_genuine_host_cas_refusal_is_reported_precisely(tmp_path,monkeypatch):
    module=cli_module();subject=store(tmp_path)
    with DesktopService(state_root=subject.state_root,settings_store=subject) as service:
        with local_channel.LocalChannelServer(service):
            code,out,err=real_cli(subject.state_root,lines=cold_lines(tmp_path),request_id="first-save")
            assert code==0 and "已保存" in out and not err,(out,err)
            original=module._request;state={}
            def racing(bound,method,payload,request_id=None):
                if method=="settings.save" and "done" not in state:
                    state["done"]=True  # a real competing save through the real pipe before the CLI's save lands
                    other=local_channel.bind_local_channel(subject.state_root)
                    current=original(other,"settings.read",{})
                    intent=dict(provider=dict(model="racer-v9"))
                    preview=original(other,"settings.validate",dict(intent=intent))
                    original(other,"settings.save",dict(intent=intent,expectedRevision=current["currentRevision"],
                        confirmedScopeDigest=preview["scopeDigest"]),request_id="racer-save")
                return original(bound,method,payload,request_id)
            monkeypatch.setattr(module,"_request",racing)
            changed=cold_lines(tmp_path);changed[2]="synthetic-v4"
            code,out,err=real_cli(subject.state_root,lines=changed,request_id="loser-save")
            monkeypatch.setattr(module,"_request",original)
            assert code==2 and "SETTINGS_REVISION_CONFLICT" in err and "UNKNOWN" not in out+err,(out,err)
            assert subject.read()["editable"]["provider"]["model"]=="racer-v9"  # the competing save won
            assert service.db.execute("SELECT count(*) FROM requests").fetchone()[0]==2  # refused save left no row


def test_cli_grant_view_revoke_commands_executables_binds_absolute_path_and_digest(tmp_path,monkeypatch):
    """The saved list IS the grant: grant keeps an absolute path + reviewed sha256,
    view is read-only, preview never saves, and revoke replaces the whole group."""
    import hashlib
    module=cli_module();subject=store(tmp_path)
    proposal=intent(tmp_path);preview=subject.validate(proposal)
    subject.save(proposal,preview["currentRevision"],preview["scopeDigest"])
    executable=tmp_path/"tool.exe";executable.write_bytes(b"synthetic-binary")
    digest=hashlib.sha256(executable.read_bytes()).hexdigest()
    with DesktopService(state_root=subject.state_root,settings_store=subject) as service:
        code,out,err,calls=controller(module,subject,service,["保存"],monkeypatch,
            settings_action="grant",alias="tool",path=str(executable),sha256=digest)
        assert code==0 and "已保存" in out and not err,(out,err)
        stored=subject.read()["editable"]["commands_executables"]
        assert stored==[dict(alias="tool",path=str(executable),sha256=digest)]
        code,out,err,calls=controller(module,subject,service,[],monkeypatch,settings_action="executables",json=True)
        assert code==0 and json.loads(out)["commandsExecutables"]==stored,(out,err)
        assert [item["method"] for item in calls]==["settings.context","settings.read"]
        code,out,err,calls=controller(module,subject,service,[],monkeypatch,settings_action="revoke",all=True,alias=None,preview=True)
        assert code==0 and "commandsExecutables" in out,(code,out,err)
        assert [item["method"] for item in calls]==["settings.context","settings.read","settings.validate"]
        assert subject.read()["editable"]["commands_executables"]==stored  # preview never saves
        code,out,err,calls=controller(module,subject,service,["保存"],monkeypatch,settings_action="revoke",all=True,alias=None)
        assert code==0 and "已保存" in out and not err,(out,err)
        assert subject.read()["editable"]["commands_executables"]==[]


def test_cli_grant_refuses_relative_path_bad_digest_and_unconfigured_base(tmp_path,monkeypatch):
    module=cli_module();subject=store(tmp_path)
    executable=tmp_path/"tool.exe";executable.write_bytes(b"synthetic-binary")
    with DesktopService(state_root=subject.state_root,settings_store=subject) as service:
        code,out,err,calls=controller(module,subject,service,[],monkeypatch,
            settings_action="grant",alias="tool",path=str(executable),sha256="0"*64)
        assert code==2 and "SETTINGS_INVALID" in err and not subject.path.exists(),(code,out,err)
    proposal=intent(tmp_path);preview=subject.validate(proposal)
    subject.save(proposal,preview["currentRevision"],preview["scopeDigest"])
    with DesktopService(state_root=subject.state_root,settings_store=subject) as service:
        code,out,err,calls=controller(module,subject,service,[],monkeypatch,
            settings_action="grant",alias="tool",path="tool.exe",sha256="0"*64)
        assert code==2 and "SETTINGS_INPUT_INVALID" in err,(code,out,err)
        code,out,err,calls=controller(module,subject,service,["保存"],monkeypatch,
            settings_action="grant",alias="tool",path=str(executable),sha256="0"*64)
        assert code==2 and "SETTINGS_INVALID" in err,(code,out,err)  # Host re-hashes the actual file
        assert subject.read()["editable"]["commands_executables"]==[]


def test_openai_preset_uses_host_defaults_and_requires_review_before_save(tmp_path, monkeypatch):
    subject=store(tmp_path)
    proposal=intent(tmp_path)
    workspace=proposal["workspace_allowlist"][0]
    lines=["","","synthetic-model","","","","",workspace,"yes","no","production",
           "","","","","","","32768","high","保存"]
    cli=cli_module()
    received=[]
    with DesktopService(state_root=subject.state_root,settings_store=subject) as service:
        class Bound:
            def request(self,request,**kwargs):
                received.append(request["method"])
                return service.handle(request)
        monkeypatch.setattr(cli,"bind_local_channel",lambda _: Bound())
        out,err=io.StringIO(),io.StringIO()
        args=cli_args(subject.state_root,preset="openai")
        assert cli.run_settings(args,stdin=TTY("\n".join(lines)+"\n"),stdout=out,stderr=err)==0, err.getvalue()
        assert received==["settings.context","settings.read","settings.providerOptions",
                          "settings.validate","settings.save","settings.read"]
    edited=subject.read()["editable"]
    assert edited["capabilities"]==["read"] and edited["commands_executables"]==[]
    assert edited["task_budget"]["tokens"]==1048576 and edited["task_max_turns"]==16
    assert edited["model_request_bounds"]["tokens"]==32768
    assert edited["provider"]["protocol"]=="openai_responses"
    assert edited["provider"]["reasoning_effort"]=="high"
    assert edited["provider"]["request_timeout_seconds"]==180
