"""Private MCP originals remain Core-readable; presentation never reads their bodies."""
from pathlib import Path
from types import SimpleNamespace
import hashlib,json,threading
import pytest
from zonghe_runtime.runtime.native_mcp import McpRawStorage,NativeMcpRefused
from zonghe_runtime.runtime.raw_artifacts import TypedRawArtifactStorage
from zonghe_runtime.desktop.backend import NativeDesktopBackend
from zonghe_runtime.desktop.facade import IntegratedDesktopFacade
from zonghe_runtime.desktop.service import ServiceError,empty_snapshot

@pytest.fixture(autouse=True)
def no_transport(monkeypatch):
    import subprocess,socket
    def forbidden(*a,**k):raise AssertionError('NO_CORE_PEER_PROCESS_SOCKET')
    monkeypatch.setattr(subprocess.Popen,'__init__',forbidden)
    monkeypatch.setattr(socket,'socket',forbidden)

def private_id(label):return 'mcp-raw:'+hashlib.sha256(label.encode()).hexdigest()

def backend(tmp_path):
    value=object.__new__(NativeDesktopBackend);value._closed=False;value._lock=threading.RLock()
    value._snapshot=empty_snapshot('fixture');value._snapshot['activeSessionId']='task';value._snapshot['header']['taskId']='task'
    record=dict(task_id='task',host=dict(artifact_root=str(tmp_path),capabilities=['read'],draft=dict(verification_plan=[])),payload=dict(workspacePath=str(tmp_path)))
    value._starts={'request':record};value._tasks={'task':record};value._facade_task='task';value._rows=[]
    value._approval_commands={}
    value._activity_journals={}
    value.config=SimpleNamespace(workspace_allowlist=(tmp_path,),native_command_config=None)
    facade=object.__new__(IntegratedDesktopFacade);facade._session=None
    facade.view=lambda:SimpleNamespace(run_id='run');facade.native_output_reviews=lambda:();facade.native_approval_records=lambda:()
    facade.artifact_catalogue=lambda:();value._facade=facade
    value._update_timeline_locked=lambda:None;value._write_start_locked=lambda _:None;value._persist_projection_locked=lambda:None
    return value

def test_real_publish_mixed_private_streams_preserves_public_stdout_without_reading_private(tmp_path,monkeypatch):
    host=backend(tmp_path);rawroot=tmp_path/'raw';raw=TypedRawArtifactStorage(root=rawroot)
    raw.save(artifact_id='native:fixture:final:stdout',stream='stdout',data=b'public',capture_complete=True)
    private=McpRawStorage(rawroot,max_bytes=8192,max_records=16)
    for stream in ('stdin','stdout','stderr','http_request','http_headers','http_body'):private.save(private_id(stream),stream,b'synthetic',True)
    seen=[];original=TypedRawArtifactStorage._load
    def checked(self,identifier):
        seen.append(identifier)
        assert not identifier.startswith('mcp-raw:'),'PRIVATE_BODY_DECODER_REACHED'
        return original(self,identifier)
    monkeypatch.setattr(TypedRawArtifactStorage,'_load',checked)
    host._publish('RUNNING')
    assert [a['artifactId'] for a in host._snapshot['artifacts']]==['native:fixture:final:stdout']
    assert not any(row['kind']=='RAW_ARTIFACT_UNAVAILABLE' for row in host._rows)
    assert seen==['native:fixture:final:stdout']

@pytest.mark.parametrize('stream',['stdin','stdout','http_headers','http_body'])
def test_real_read_artifact_denies_private_before_strict_reader(tmp_path,monkeypatch,stream):
    host=backend(tmp_path);identifier=private_id(stream)
    McpRawStorage(tmp_path/'raw',max_bytes=1024,max_records=8).save(identifier,stream,b'synthetic',True)
    def forbidden(*a,**k):raise AssertionError('BODY_READ_BEFORE_PRIVACY_CHECK')
    monkeypatch.setattr(TypedRawArtifactStorage,'read_page',forbidden)
    with pytest.raises(ServiceError,match='UNKNOWN_ARTIFACT'):host._read_artifact(dict(artifactId=identifier))

@pytest.mark.parametrize('label',['closed','enabled','disabled'])
def test_private_visibility_independent_of_current_registry_state(label):
    facade=object.__new__(IntegratedDesktopFacade)
    assert not facade.native_raw_public(private_id(label))

@pytest.mark.parametrize('identifier',['raw','mcp-raw:'+'A'*64,'mcp-raw:'+'a'*63,'mcp-raw:'+'a'*65])
def test_private_writer_rejects_invalid_namespace_before_write(tmp_path,identifier):
    with pytest.raises(NativeMcpRefused,match='RAW_ID'):McpRawStorage(tmp_path,max_bytes=1024,max_records=8).save(identifier,'stdin',b'x',True)
    assert not tuple(tmp_path.iterdir())

def test_private_malformed_metadata_does_not_silently_disappear(tmp_path):
    host=backend(tmp_path);raw=McpRawStorage(tmp_path/'raw',max_bytes=1024,max_records=8);identifier=private_id('bad')
    raw.save(identifier,'stdin',b'x',True);_,meta=raw.paths(identifier);value=json.loads(meta.read_bytes());value['unexpected']=True;meta.write_text(json.dumps(value))
    host._publish('RUNNING')
    assert any(row['kind']=='RAW_ARTIFACT_UNAVAILABLE' and row['summary']=='ARTIFACT_METADATA_INVALID' for row in host._rows)

@pytest.mark.parametrize('identifier',['mcp-raw:','mcp-raw:malformed','mcp-raw:'+'A'*64])
def test_private_malformed_prefix_is_denied_before_any_body_or_registry_lookup(tmp_path,monkeypatch,identifier):
    host=backend(tmp_path)
    def forbidden(*a,**k):raise AssertionError('BODY_OR_REGISTRY_READ_BEFORE_PRIVACY_CHECK')
    monkeypatch.setattr(TypedRawArtifactStorage,'read_page',forbidden)
    host._facade.native_raw_public=forbidden
    with pytest.raises(ServiceError,match='UNKNOWN_ARTIFACT'):host._read_artifact(dict(artifactId=identifier))
