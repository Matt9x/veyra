import hashlib,json,sys
from pathlib import Path
from types import SimpleNamespace
import pytest
from zonghe_runtime.runtime.tools import ToolInvocation
from zonghe_runtime.runtime.native_paths import NativePathPolicy
from zonghe_runtime.runtime.native_commands import NativeCommandCapture


def test_local_git_configuration_is_digest_bound_and_rejects_includes(tmp_path):
    from zonghe_runtime.runtime.native_git import validate_git_config,NativeGitRefused
    path=tmp_path/"reviewed-config.txt"
    raw=b'[core]\nrepositoryformatversion = 0\nbare = false\n[remote "origin"]\nurl = https://SYNTHETIC_PRIVATE_VALUE@example.invalid/repo\n'
    path.write_bytes(raw)
    digest=hashlib.sha256(raw).hexdigest()
    result=validate_git_config(path,digest)
    assert result["sha256"]==digest and "SYNTHETIC_PRIVATE_VALUE" not in json.dumps(result)
    with pytest.raises(NativeGitRefused,match="GIT_CONFIG_DIGEST_CHANGED"):validate_git_config(path,"0"*64)
    raw=b'[include]\npath = SYNTHETIC_PRIVATE_PROFILE\n';path.write_bytes(raw)
    with pytest.raises(NativeGitRefused,match="GIT_CONFIG_INCLUDE_REFUSED"):validate_git_config(path,hashlib.sha256(raw).hexdigest())


def test_git_status_fixed_flags_literal_paths_and_filtered_scope(tmp_path,monkeypatch):
    from zonghe_runtime.runtime.native_git import NativeGitAdapter,NativeGitConfig
    (tmp_path/"allowed.txt").write_text("visible");(tmp_path/"private.key").write_text("synthetic")
    calls=[]
    class Runner:
        def __init__(self,**kwargs):self.kwargs=kwargs;self.last_capture=None
        def invoke(self,invocation):
            argv=invocation.args["argv"];calls.append(argv)
            body=b"allowed.txt\0private.key\0" if "ls-files" in argv else b" M allowed.txt\0"
            self.last_capture=NativeCommandCapture(invocation.attempt_id,body,b"",True,True,0,"SUCCEEDED",len(body),1,123,"mock-typed-capture","",tuple([str(Path(sys.executable).resolve()),*argv[1:]]),str(tmp_path),"windows_job",True)
        def cancel(self):pass
    monkeypatch.setattr("zonghe_runtime.runtime.native_git.NativeCommandAdapter",Runner)
    monkeypatch.setattr("zonghe_runtime.runtime.native_git.repository_git_metadata",lambda *args,**kwargs:{"git_dir":tmp_path/".git","sha256":"a"*64})
    adapter=NativeGitAdapter(workspace_root=tmp_path,config=NativeGitConfig(git_executable=sys.executable,repo_local_config_sha256="a"*64),
        path_policy=lambda:NativePathPolicy(tmp_path,read_scopes=(".",),write_scopes=()))
    result=adapter.invoke(ToolInvocation("attempt","git_status","digest",{}))
    assert "allowed.txt" in result.payload and "private.key" not in result.payload
    assert result.capture_complete is False # filtering metadata is explicit, never silently complete
    assert "--literal-pathspecs" in calls[-1] and "--no-optional-locks" in calls[-1]
    assert "core.fsmonitor=false" in calls[-1] and "core.hooksPath=/dev/null" in calls[-1]
    assert calls[-1][calls[-1].index("--")+1:]==["allowed.txt"]
    assert adapter.last_capture.stdout==b" M allowed.txt\0" # actual raw capture, not parsed/filtered reconstruction

def test_legacy_dotted_include_is_refused_without_reading_target(tmp_path):
    from zonghe_runtime.runtime.native_git import validate_git_config,NativeGitRefused
    raw=b'[includeIf.synthetic]\npath = NOT_READ\n'
    path=tmp_path/'config.txt';path.write_bytes(raw)
    with pytest.raises(NativeGitRefused,match='GIT_CONFIG_INCLUDE_REFUSED'):
        validate_git_config(path,hashlib.sha256(raw).hexdigest())

def test_native_manifest_and_broker_git_registration_are_one_configured_surface(tmp_path):
    from zonghe_runtime.runtime.session import RuntimeSession
    from zonghe_runtime.runtime.native_git import NativeGitConfig,NativeGitAdapter
    from zonghe_runtime.runtime.tool_wiring import ToolRegistry
    session=RuntimeSession.__new__(RuntimeSession)
    session.native_host_config=tmp_path/'host.json';session.extension_tools=None
    session.sdk_config=session.native_child_config=session.native_command_config=None
    session.native_git_config=NativeGitConfig(sys.executable,'a'*64)
    session.native_job_config=None
    session.workspace=tmp_path;session.registry=ToolRegistry();session.broker=SimpleNamespace(adapters={})
    session.tool_call_bounds=SimpleNamespace(output_bytes=65536,wall_seconds=30)
    session._configure_native_git_jobs()
    descriptor=session.model_manifest().get('git_diff')
    assert descriptor.configured and [arg.name for arg in descriptor.arguments]==['paths']
    assert isinstance(session.broker.adapters['git_diff'],NativeGitAdapter)
    assert session.registry.get('git_diff').effect_class.name==descriptor.effect_class.name
    session.native_git_config=None;session._configure_native_git_jobs()
    assert not session.model_manifest().get('git_diff').configured and 'git_diff' not in session.broker.adapters


def test_actual_temp_git_nonempty_diff_is_scoped_and_original_capture(tmp_path):
    import shutil,subprocess,os,tempfile
    from zonghe_runtime.runtime.native_git import NativeGitAdapter,NativeGitConfig
    from zonghe_runtime.runtime.native_commands import NativeCommandConfig
    from zonghe_runtime.runtime.native_git import git_environment
    executable=shutil.which('git')
    if not executable:pytest.skip('trusted git executable unavailable')
    root=(tmp_path/'owned-git-fixture').resolve()
    assert Path(tempfile.gettempdir()).resolve() in root.parents
    root.mkdir();(root/'answer.txt').write_bytes(b'before\n');(root/'private.key').write_bytes(b'synthetic excluded\n')
    env=git_environment(NativeCommandConfig((('git',executable),)))
    prefix=[executable,'-c','user.name=test','-c','user.email=test@example.com','-c','core.hooksPath=/dev/null']
    for arguments in (['init','--initial-branch=codex/fixture'],['add','--','answer.txt','private.key'],['commit','-m','synthetic fixture']):
        subprocess.run([*prefix,*arguments],cwd=root,env=env,check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,encoding='utf-8',errors='replace')
    (root/'answer.txt').write_bytes(b'after\n')
    digest=hashlib.sha256((root/'.git/config').read_bytes()).hexdigest()
    adapter=NativeGitAdapter(workspace_root=root,config=NativeGitConfig(executable,digest),path_policy=lambda:NativePathPolicy(root,read_scopes=('answer.txt',),write_scopes=()))
    outcome=adapter.invoke(ToolInvocation('actual-git-diff','git_diff','fixture',{'paths':['answer.txt']}))
    assert not outcome.failed and outcome.capture_complete and adapter.last_program_complete
    assert '-before' in outcome.payload and '+after' in outcome.payload and 'private.key' not in outcome.payload
    assert b'-before' in adapter.last_capture.stdout and b'+after' in adapter.last_capture.stdout
    assert len(adapter.phase_captures)==2 and outcome.output_bytes==sum(c.observed_bytes for c in adapter.phase_captures)
    assert outcome.output_digest==hashlib.sha256(b''.join(c.stdout+c.stderr for c in adapter.phase_captures)).hexdigest()

def test_git_rejects_capture_from_different_program_attempt(tmp_path,monkeypatch):
    from zonghe_runtime.runtime.native_git import NativeGitAdapter,NativeGitConfig
    (tmp_path/'answer.txt').write_text('synthetic')
    class WrongCapture:
        def __init__(self,**kwargs):self.last_capture=None
        def invoke(self,inv):
            self.last_capture=NativeCommandCapture('other-attempt',b'answer.txt\0',b'',True,True,0,'SUCCEEDED',11,1,1,'synthetic','',tuple(inv.args['argv']),str(tmp_path),'windows_job',True)
        def cancel(self):pass
    monkeypatch.setattr('zonghe_runtime.runtime.native_git.NativeCommandAdapter',WrongCapture)
    monkeypatch.setattr('zonghe_runtime.runtime.native_git.repository_git_metadata',lambda *args,**kwargs:{'git_dir':tmp_path/'.git'})
    adapter=NativeGitAdapter(workspace_root=tmp_path,config=NativeGitConfig(sys.executable,'a'*64),path_policy=lambda:NativePathPolicy(tmp_path,read_scopes=('answer.txt',),write_scopes=()))
    out=adapter.invoke(ToolInvocation('correct-attempt','git_diff','digest',{}))
    assert out.failed and not out.capture_complete and adapter.last_program_reason=='GIT_CAPTURE_BINDING_MISMATCH'

def test_cancel_between_git_phases_never_dispatches_second_phase(tmp_path,monkeypatch):
    from zonghe_runtime.runtime.native_git import NativeGitAdapter,NativeGitConfig
    (tmp_path/'answer.txt').write_text('synthetic');calls=[];adapter=None
    class Runner:
        def __init__(self,**kwargs):self.last_capture=None
        def invoke(self,inv):
            calls.append(inv.args['argv'])
            raw=b'answer.txt\0'
            self.last_capture=NativeCommandCapture(inv.attempt_id,raw,b'',True,True,0,'SUCCEEDED',len(raw),1,1,'synthetic','',tuple([str(Path(sys.executable).resolve()),*inv.args['argv'][1:]]),str(tmp_path),'windows_job',True)
            adapter.cancel()
        def cancel(self):pass
    monkeypatch.setattr('zonghe_runtime.runtime.native_git.NativeCommandAdapter',Runner)
    monkeypatch.setattr('zonghe_runtime.runtime.native_git.repository_git_metadata',lambda *args,**kwargs:{'git_dir':tmp_path/'.git'})
    adapter=NativeGitAdapter(workspace_root=tmp_path,config=NativeGitConfig(sys.executable,'a'*64),path_policy=lambda:NativePathPolicy(tmp_path,read_scopes=('answer.txt',),write_scopes=()))
    out=adapter.invoke(ToolInvocation('cancel','git_diff','d',{}))
    assert out.failed and not out.capture_complete and len(calls)==1
    assert adapter.last_program_reason=='GIT_PROGRAM_CANCELLED'

def test_git_metadata_scan_is_bounded_before_any_git_program(tmp_path):
    from zonghe_runtime.runtime.native_git import repository_git_metadata,NativeGitRefused
    git=tmp_path/'.git';git.mkdir();(git/'config').write_bytes(b'[core]\nbare=false\n')
    for i in range(8):(git/f'synthetic-{i}').write_bytes(b'not real Git metadata')
    with pytest.raises(NativeGitRefused,match='GIT_METADATA_ENTRY_LIMIT'):
        repository_git_metadata(tmp_path,hashlib.sha256((git/'config').read_bytes()).hexdigest(),max_entries=4)

def test_git_scope_preflight_refuses_private_directory_before_program(tmp_path,monkeypatch):
    from zonghe_runtime.runtime.native_git import NativeGitAdapter,NativeGitConfig
    (tmp_path/'.ssh').mkdir();(tmp_path/'.ssh/.gitignore').write_text('synthetic private metadata')
    calls=[]
    monkeypatch.setattr('zonghe_runtime.runtime.native_git.repository_git_metadata',lambda *args,**kwargs:{'git_dir':tmp_path/'.git'})
    monkeypatch.setattr('zonghe_runtime.runtime.native_git.NativeCommandAdapter',lambda **kwargs:calls.append(kwargs))
    adapter=NativeGitAdapter(workspace_root=tmp_path,config=NativeGitConfig(sys.executable,'a'*64),path_policy=lambda:NativePathPolicy(tmp_path,read_scopes=('.',),write_scopes=()))
    out=adapter.invoke(ToolInvocation('private','git_status','d',{}))
    assert out.failed and not calls and adapter.last_program_reason=='GIT_PRIVATE_DIRECTORY_INPUT'
